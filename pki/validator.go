package pki

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sync/singleflight"
)

const (
	// DefaultValidatorBatchLimit is the default maximum number of pending CA
	// requests processed per polling cycle.
	DefaultValidatorBatchLimit uint32 = 100

	maxValidatorConcurrency = 4
	maxCycleCachePrealloc   = 16

	asn1SequenceTag byte = 0x30

	pemTypeCertRequest    = "CERTIFICATE REQUEST"
	pemTypeNewCertRequest = "NEW CERTIFICATE REQUEST"
)

// PendingRequest represents one pending row fetched from the AD CS database.
type PendingRequest struct {
	RequestID           uint32
	RequesterName       string
	CertificateTemplate string
	RawRequest          []byte
	RequestAttributes   string
}

// PendingRequestStore abstracts the MS-CSRA operations required by Validator.
type PendingRequestStore interface {
	ListPending(ctx context.Context, limit uint32) ([]PendingRequest, error)
	Approve(ctx context.Context, requestID uint32) (uint32, error)
	Deny(ctx context.Context, requestID uint32) error
}

// ComputerDirectory abstracts Active Directory computer SPN lookup.
type ComputerDirectory interface {
	LookupComputer(ctx context.Context, samAccountName string) (ComputerSPNInfo, error)
}

// DNSVerifier optionally checks that a requested DNS alias still resolves to
// the requesting host (defending against stale SPNs after a DNS cutover).
type DNSVerifier interface {
	VerifyHostDNS(ctx context.Context, alias, canonicalHost string) error
}

// ValidatorConfig configures a Validator instance.
type ValidatorConfig struct {
	// Templates lists the allowed template identifiers (CNs and/or OIDs).
	// Pending requests for any other template are ignored untouched.
	Templates []string
	// AllowedDomains restricts derived DNS SANs to strict subdomains of these zones.
	AllowedDomains []string
	// AllowedRequesterDomains optionally restricts the NetBIOS or DNS domain/realm
	// portion of Request.RequesterName (for example, "CORP" or "corp.example.com").
	// When non-empty, requests whose requester domain is missing or outside this
	// set are rejected with ErrCSRValidation, preventing cross-domain sAMAccountName
	// collisions in multi-domain forests. When empty, the validator assumes a
	// single-domain CA deployment.
	AllowedRequesterDomains []string
	// AllowedServiceClasses restricts which SPN service classes contribute SANs.
	// When empty, DefaultAllowedSPNServiceClasses() is used.
	AllowedServiceClasses []string
	// IncludeAdditionalDNSHostNames includes msDS-AdditionalDnsHostName in allowed SANs.
	IncludeAdditionalDNSHostNames bool
	// RequireCNInAllowed requires CSR Subject CN to be non-empty and in allowed SANs.
	RequireCNInAllowed bool
	// VerifyDNS enables live DNS CNAME/IP cross-checking for every requested SAN.
	VerifyDNS bool
	// DenyInvalid calls DenyRequest on requests that fail validation. When false,
	// invalid requests are logged and left pending for manual review.
	DenyInvalid bool
	// DryRun logs validation decisions without calling Approve or Deny on the CA.
	DryRun bool
	// BatchLimit caps the number of pending requests fetched per cycle.
	BatchLimit uint32
	// Logger receives structured audit events. Defaults to slog.DiscardHandler.
	Logger *slog.Logger
}

// ValidationStats summarizes one ProcessOnce cycle.
type ValidationStats struct {
	Scanned  int
	Skipped  int
	Approved int
	Denied   int
	Errors   int
}

// Validator evaluates pending AD CS certificate requests against Active Directory
// computer SPNs and approves or denies them via MS-CSRA.
type Validator struct {
	store            PendingRequestStore
	directory        ComputerDirectory
	dns              DNSVerifier
	cfg              ValidatorConfig
	spnPolicy        SPNSANPolicy
	templates        map[string]struct{}
	requesterDomains map[string]struct{}
	logger           *slog.Logger
}

// NewValidator constructs a Validator with the provided dependencies and config.
func NewValidator(store PendingRequestStore, dir ComputerDirectory, dnsVerifier DNSVerifier, cfg ValidatorConfig) (*Validator, error) {
	if store == nil {
		return nil, errors.New("pending request store is required")
	}
	if dir == nil {
		return nil, errors.New("computer directory is required")
	}
	tplSet := buildLowerSet(cfg.Templates)
	if len(tplSet) == 0 {
		return nil, errors.New("at least one allowed template CN or OID is required")
	}
	normalizedDomains := normalizeAllowedDomains(cfg.AllowedDomains)
	if len(normalizedDomains) == 0 {
		return nil, errors.New("at least one allowed DNS domain is required")
	}
	if cfg.VerifyDNS && dnsVerifier == nil {
		dnsVerifier = &DefaultDNSVerifier{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = discardLogger
	}

	// Clone caller-supplied slices so post-construction mutations cannot race
	// with concurrent ProcessOnce workers.
	cfgCopy := cfg
	cfgCopy.Templates = slices.Clone(cfg.Templates)
	cfgCopy.AllowedDomains = normalizedDomains
	cfgCopy.AllowedRequesterDomains = slices.Clone(cfg.AllowedRequesterDomains)
	cfgCopy.AllowedServiceClasses = slices.Clone(cfg.AllowedServiceClasses)

	return &Validator{
		store:     store,
		directory: dir,
		dns:       dnsVerifier,
		cfg:       cfgCopy,
		spnPolicy: SPNSANPolicy{
			AllowedDomains:                normalizedDomains,
			AllowedServiceClasses:         cfgCopy.AllowedServiceClasses,
			IncludeAdditionalDNSHostNames: cfgCopy.IncludeAdditionalDNSHostNames,
		},
		templates:        tplSet,
		requesterDomains: buildLowerSet(cfgCopy.AllowedRequesterDomains),
		logger:           logger,
	}, nil
}

type cachedComputerResult struct {
	info ComputerSPNInfo
	err  error
}

type dnsCacheKey struct {
	alias     string
	canonical string
}

type cycleCache struct {
	mu        sync.Mutex
	computers map[string]cachedComputerResult
	dns       map[dnsCacheKey]error
	compSF    singleflight.Group
	dnsSF     singleflight.Group
}

type evaluatedRequest struct {
	req       PendingRequest
	result    CSRValidationResult
	err       error
	evaluated bool
}

// ProcessOnce fetches the current pending queue and evaluates every request
// matching the configured template(s). Evaluation (AD + DNS lookups) runs with
// bounded concurrency and per-key request coalescing; CA Approve/Deny mutations
// are applied sequentially in deterministic order.
func (v *Validator) ProcessOnce(ctx context.Context) (ValidationStats, error) {
	var stats ValidationStats
	if v == nil || v.store == nil || v.directory == nil {
		return stats, errors.New("validator is not initialized")
	}
	ctx = safeContext(ctx)
	if err := ctx.Err(); err != nil {
		return stats, fmt.Errorf("validation canceled: %w", err)
	}
	pending, err := v.store.ListPending(ctx, cmp.Or(v.cfg.BatchLimit, DefaultValidatorBatchLimit))
	if err != nil {
		return stats, fmt.Errorf("fetch pending requests: %w", err)
	}
	stats.Scanned = len(pending)

	matched := make([]PendingRequest, 0, len(pending))
	for _, req := range pending {
		if _, ok := v.templates[strings.ToLower(strings.TrimSpace(req.CertificateTemplate))]; !ok {
			stats.Skipped++
			continue
		}
		matched = append(matched, req)
	}
	if len(matched) == 0 {
		return stats, nil
	}

	cache := &cycleCache{
		computers: make(map[string]cachedComputerResult, min(len(matched), maxCycleCachePrealloc)),
		dns:       make(map[dnsCacheKey]error, min(len(matched), maxCycleCachePrealloc)),
	}
	results := v.evaluateBatch(ctx, matched, cache)

	for _, item := range results {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return stats, fmt.Errorf("validation interrupted: %w", ctxErr)
		}
		if !item.evaluated {
			continue
		}
		v.applyEvaluation(ctx, item, &stats)
	}
	return stats, nil
}

func (v *Validator) evaluateBatch(ctx context.Context, matched []PendingRequest, cache *cycleCache) []evaluatedRequest {
	results := make([]evaluatedRequest, len(matched))
	workers := min(len(matched), maxValidatorConcurrency)
	if workers <= 1 {
		for i, req := range matched {
			if ctx.Err() != nil {
				break
			}
			results[i] = v.evaluateRequestSafe(ctx, req, cache)
		}
		return results
	}

	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for {
				if ctx.Err() != nil {
					return
				}
				idx := int(nextIdx.Add(1) - 1)
				if idx >= len(matched) {
					return
				}
				results[idx] = v.evaluateRequestSafe(ctx, matched[idx], cache)
			}
		})
	}
	wg.Wait()
	return results
}

func (v *Validator) evaluateRequestSafe(ctx context.Context, req PendingRequest, cache *cycleCache) evaluatedRequest {
	out := evaluatedRequest{req: req, evaluated: true}
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				out.err = fmt.Errorf("panic evaluating request %d: %v", req.RequestID, recovered)
			}
		}()
		out.result, out.err = v.evaluateRequest(ctx, req, cache)
	}()
	return out
}

func (v *Validator) applyEvaluation(ctx context.Context, item evaluatedRequest, stats *ValidationStats) {
	if item.err != nil {
		if errors.Is(item.err, ErrCSRValidation) {
			v.handleViolation(ctx, item.req, item.err.Error(), stats)
			return
		}
		stats.Errors++
		v.logger.Error("transient error evaluating pending request; leaving pending",
			"request_id", item.req.RequestID,
			"requester", item.req.RequesterName,
			"template", item.req.CertificateTemplate,
			"err", item.err,
		)
		return
	}
	v.handleApproval(ctx, item.req, item.result, stats)
}

func (v *Validator) evaluateRequest(ctx context.Context, req PendingRequest, cache *cycleCache) (CSRValidationResult, error) {
	domain, sam, ok := ParseRequesterComputerSAM(req.RequesterName)
	if !ok {
		return CSRValidationResult{}, fmt.Errorf("%w: requester %q is not an AD computer account", ErrCSRValidation, req.RequesterName)
	}
	if len(v.requesterDomains) > 0 {
		if _, allowed := v.requesterDomains[strings.ToLower(domain)]; !allowed {
			return CSRValidationResult{}, fmt.Errorf("%w: requester domain %q is not in allowed requester domains", ErrCSRValidation, domain)
		}
	}

	compInfo, err := v.lookupComputerCached(ctx, sam, cache)
	if err != nil {
		if errors.Is(err, ErrComputerNotFound) {
			return CSRValidationResult{}, fmt.Errorf("%w: computer account %q not found in AD", ErrCSRValidation, sam)
		}
		return CSRValidationResult{}, err
	}
	if !compInfo.Enabled {
		return CSRValidationResult{}, fmt.Errorf("%w: computer account %q is disabled in AD", ErrCSRValidation, sam)
	}

	allowedFQDNs := ExtractAllowedFQDNs(compInfo, v.spnPolicy)
	rawDER, err := decodeRawRequestDER(req.RawRequest)
	if err != nil {
		return CSRValidationResult{}, fmt.Errorf("%w: invalid CSR encoding: %w", ErrCSRValidation, err)
	}

	res, err := ValidatePendingRequest(rawDER, req.RequestAttributes, CSRValidationPolicy{
		AllowedDNSNames:          allowedFQDNs,
		RequireCNInAllowed:       v.cfg.RequireCNInAllowed,
		DenyRequestAttributesSAN: true,
		AllowServerAuthEKUOnly:   true,
	})
	if err != nil {
		return CSRValidationResult{}, err
	}

	if v.cfg.VerifyDNS && v.dns != nil {
		for _, dnsName := range res.DNSNames {
			if dnsErr := v.verifyDNSCached(ctx, dnsName, compInfo.DNSHostName, cache); dnsErr != nil {
				return CSRValidationResult{}, dnsErr
			}
		}
	}
	return res, nil
}

func (v *Validator) lookupComputerCached(ctx context.Context, sam string, cache *cycleCache) (ComputerSPNInfo, error) {
	key := strings.ToLower(sam)
	cache.mu.Lock()
	if res, ok := cache.computers[key]; ok {
		cache.mu.Unlock()
		return res.info, res.err
	}
	cache.mu.Unlock()

	val, _, _ := cache.compSF.Do(key, func() (any, error) {
		info, lookupErr := v.directory.LookupComputer(ctx, sam)
		if lookupErr != nil {
			lookupErr = fmt.Errorf("lookup computer %q: %w", sam, lookupErr)
		}
		res := cachedComputerResult{info: info, err: lookupErr}
		if lookupErr == nil || errors.Is(lookupErr, ErrComputerNotFound) {
			cache.mu.Lock()
			cache.computers[key] = res
			cache.mu.Unlock()
		}
		return res, nil
	})
	res, _ := val.(cachedComputerResult)
	return res.info, res.err
}

func (v *Validator) verifyDNSCached(ctx context.Context, alias, canonicalHost string, cache *cycleCache) error {
	key := dnsCacheKey{alias: normalizeFQDN(alias), canonical: normalizeFQDN(canonicalHost)}
	cache.mu.Lock()
	if err, ok := cache.dns[key]; ok {
		cache.mu.Unlock()
		return err
	}
	cache.mu.Unlock()

	flightKey := key.alias + "\x00" + key.canonical
	val, _, _ := cache.dnsSF.Do(flightKey, func() (any, error) {
		dnsErr := v.dns.VerifyHostDNS(ctx, alias, canonicalHost)
		if dnsErr != nil {
			dnsErr = fmt.Errorf("verify DNS %q against %q: %w", alias, canonicalHost, dnsErr)
		}
		if dnsErr == nil || errors.Is(dnsErr, ErrCSRValidation) {
			cache.mu.Lock()
			cache.dns[key] = dnsErr
			cache.mu.Unlock()
		}
		return dnsErr, nil
	})
	dnsErr, _ := val.(error)
	return dnsErr
}

func (v *Validator) handleViolation(ctx context.Context, req PendingRequest, reason string, stats *ValidationStats) {
	v.logger.Warn("pending certificate request failed SPN-to-SAN validation",
		"request_id", req.RequestID,
		"requester", req.RequesterName,
		"template", req.CertificateTemplate,
		"reason", reason,
		"dry_run", v.cfg.DryRun,
		"deny_invalid", v.cfg.DenyInvalid,
	)
	if v.cfg.DryRun || !v.cfg.DenyInvalid {
		return
	}
	if err := v.store.Deny(ctx, req.RequestID); err != nil {
		stats.Errors++
		v.logger.Error("failed to deny invalid request",
			"request_id", req.RequestID,
			"err", err,
		)
		return
	}
	stats.Denied++
	v.logger.Info("denied invalid pending certificate request",
		"request_id", req.RequestID,
		"requester", req.RequesterName,
		"reason", reason,
	)
}

func (v *Validator) handleApproval(ctx context.Context, req PendingRequest, res CSRValidationResult, stats *ValidationStats) {
	if v.cfg.DryRun {
		v.logger.Info("dry-run: would approve pending certificate request",
			"request_id", req.RequestID,
			"requester", req.RequesterName,
			"template", req.CertificateTemplate,
			"cn", res.SubjectCN,
			"dns_sans", res.DNSNames,
		)
		stats.Approved++
		return
	}
	disp, err := v.store.Approve(ctx, req.RequestID)
	if err != nil {
		stats.Errors++
		v.logger.Error("failed to approve validated request",
			"request_id", req.RequestID,
			"err", err,
		)
		return
	}
	// MS-CSRA §3.1.4.1.1: ResubmitRequest can return S_OK with a non-issued
	// disposition (e.g. CR_DISP_DENIED or CR_DISP_ERROR) when the CA policy
	// module rejects issuance. Only count actual issuance as Approved.
	if disp != CRDispIssued && disp != CRDispIssuedOutOfBand {
		stats.Errors++
		v.logger.Warn("CA did not issue approved certificate request",
			"request_id", req.RequestID,
			"requester", req.RequesterName,
			"template", req.CertificateTemplate,
			"disposition", DispositionName(disp),
		)
		return
	}
	stats.Approved++
	v.logger.Info("approved validated certificate request",
		"request_id", req.RequestID,
		"requester", req.RequesterName,
		"template", req.CertificateTemplate,
		"cn", res.SubjectCN,
		"dns_sans", res.DNSNames,
		"disposition", DispositionName(disp),
	)
}

func decodeRawRequestDER(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty raw request")
	}
	if len(raw) > maxCSRFileBytes {
		return nil, fmt.Errorf("raw request exceeds maximum size of %d bytes", maxCSRFileBytes)
	}
	if raw[0] == asn1SequenceTag {
		return raw, nil
	}
	if block, rest := pem.Decode(raw); block != nil {
		return decodePEMRequestBlock(block, rest)
	}
	cleaned := stripASCIIWhitespace(raw)
	if len(cleaned) == 0 {
		return nil, errors.New("empty base64 CSR")
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(cleaned)))
	n, err := base64.StdEncoding.Decode(decoded, cleaned)
	if err != nil {
		return nil, fmt.Errorf("decode base64 CSR: %w", err)
	}
	if n == 0 {
		return nil, errors.New("empty decoded base64 CSR")
	}
	return decoded[:n], nil
}

// decodePEMRequestBlock validates a decoded PEM block per RFC 7468 §7: only
// PKCS#10 CSR labels are accepted and trailing non-whitespace data is rejected.
func decodePEMRequestBlock(block *pem.Block, rest []byte) ([]byte, error) {
	if block.Type != pemTypeCertRequest && block.Type != pemTypeNewCertRequest {
		return nil, fmt.Errorf("unexpected PEM block type %q", block.Type)
	}
	if len(block.Bytes) == 0 {
		return nil, errors.New("empty PEM CSR block")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("trailing data after PEM CSR block")
	}
	return block.Bytes, nil
}

func stripASCIIWhitespace(raw []byte) []byte {
	if !bytes.ContainsAny(raw, " \t\r\n") {
		return raw
	}
	cleaned := make([]byte, 0, len(raw))
	for _, b := range raw {
		if b != '\r' && b != '\n' && b != ' ' && b != '\t' {
			cleaned = append(cleaned, b)
		}
	}
	return cleaned
}
