package pki

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"

	"golang.org/x/sync/singleflight"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/pki/internal/spn"
)

const (
	// DefaultValidatorBatchLimit is the default maximum number of pending CA
	// requests processed per polling cycle.
	DefaultValidatorBatchLimit uint32 = 100

	maxValidatorConcurrency = 4
	maxCycleCachePrealloc   = 16

	asn1SequenceTag byte = 0x30
)

// pendingRowColumns lists the AD CS database columns fetched for each pending
// request. decodePendingRow relies on this exact column ordering.
//
//nolint:gochecknoglobals // Read-only column list shared across ListPending queries.
var pendingRowColumns = []string{
	"RequestID",
	"Request.RequesterName",
	"CertificateTemplate",
	"Request.RawRequest",
	"Request.RequestAttributes",
}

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

// CSRAPendingStore adapts a CSRASession to PendingRequestStore.
type CSRAPendingStore struct {
	Session *CSRASession
}

// ListPending queries pending (Disposition == DBDispPending) requests from the CA.
func (s *CSRAPendingStore) ListPending(ctx context.Context, limit uint32) ([]PendingRequest, error) {
	if s == nil || s.Session == nil {
		return nil, errors.New("CSRA session is required")
	}
	res, err := s.Session.ListRows(ctx, CSRAListOptions{
		ColumnNames: pendingRowColumns,
		Filters:     []CSRAFilter{CSRAIntFilter("Request.Disposition", DBDispPending)},
		StartRow:    1,
		Limit:       cmp.Or(limit, DefaultValidatorBatchLimit),
		OldestFirst: true,
	})
	if err != nil {
		return nil, fmt.Errorf("list pending CSRA requests: %w", err)
	}

	out := make([]PendingRequest, 0, len(res.Rows))
	for _, row := range res.Rows {
		req, ok := decodePendingRow(row.Values)
		if ok {
			out = append(out, req)
		}
	}
	return out, nil
}

// Approve calls ICertAdminD::ResubmitRequest on the CA.
func (s *CSRAPendingStore) Approve(ctx context.Context, requestID uint32) (uint32, error) {
	if s == nil || s.Session == nil {
		return 0, errors.New("CSRA session is required")
	}
	return s.Session.ApproveRequest(ctx, requestID)
}

// Deny calls ICertAdminD::DenyRequest on the CA.
func (s *CSRAPendingStore) Deny(ctx context.Context, requestID uint32) error {
	if s == nil || s.Session == nil {
		return errors.New("CSRA session is required")
	}
	return s.Session.DenyRequest(ctx, requestID)
}

func decodePendingRow(vals []any) (PendingRequest, bool) {
	if len(vals) < len(pendingRowColumns) {
		return PendingRequest{}, false
	}
	reqID, ok := valueAsUint32(vals[0])
	if !ok || reqID == 0 {
		return PendingRequest{}, false
	}
	return PendingRequest{
		RequestID:           reqID,
		RequesterName:       valueAsString(vals[1]),
		CertificateTemplate: valueAsString(vals[2]),
		RawRequest:          valueAsBytes(vals[3]),
		RequestAttributes:   valueAsString(vals[4]),
	}, true
}

func valueAsUint32(v any) (uint32, bool) {
	switch n := v.(type) {
	case uint32:
		return n, true
	case int32:
		if n < 0 {
			return 0, false
		}
		return uint32(n), true
	case int64:
		if n < 0 || n > int64(^uint32(0)) {
			return 0, false
		}
		return uint32(n), true
	default:
		return 0, false
	}
}

func valueAsString(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case []byte:
		return string(s)
	default:
		return ""
	}
}

func valueAsBytes(v any) []byte {
	switch b := v.(type) {
	case []byte:
		return b
	case string:
		return []byte(b)
	default:
		return nil
	}
}

// ADComputerDirectory adapts an *adclient.Client to ComputerDirectory and
// caches the domain's defaultNamingContext to avoid repeating RootDSE reads.
// BaseDN may be pre-populated when the caller has already read RootDSE.
type ADComputerDirectory struct {
	Client   *adclient.Client
	BaseDN   string
	mu       sync.Mutex
	baseDN   string
	baseDNSF singleflight.Group
}

// LookupComputer fetches the computer account's SPN and DNS attributes from AD.
func (d *ADComputerDirectory) LookupComputer(ctx context.Context, samAccountName string) (ComputerSPNInfo, error) {
	if d == nil || d.Client == nil {
		return ComputerSPNInfo{}, errors.New("AD client is required")
	}
	baseDN, err := d.resolveBaseDN(ctx)
	if err != nil {
		return ComputerSPNInfo{}, err
	}
	return fetchComputerSPNInfoWithBaseDN(ctx, d.Client, baseDN, samAccountName)
}

func (d *ADComputerDirectory) resolveBaseDN(ctx context.Context) (string, error) {
	d.mu.Lock()
	if d.baseDN != "" {
		baseDN := d.baseDN
		d.mu.Unlock()
		return baseDN, nil
	}
	if preset := strings.TrimSpace(d.BaseDN); preset != "" {
		d.baseDN = preset
		d.mu.Unlock()
		return preset, nil
	}
	d.mu.Unlock()

	// Coalesce concurrent cold-start RootDSE reads across validator workers.
	type rootDSEResult struct {
		baseDN string
		err    error
	}
	val, _, _ := d.baseDNSF.Do("rootdse", func() (any, error) {
		root, readErr := directory.ReadRootDSE(ctx, d.Client)
		if readErr != nil {
			return rootDSEResult{err: fmt.Errorf("read RootDSE: %w", readErr)}, nil
		}
		if root.DefaultNamingContext == "" {
			return rootDSEResult{err: errors.New("RootDSE missing defaultNamingContext")}, nil
		}
		d.mu.Lock()
		if d.baseDN == "" {
			d.baseDN = root.DefaultNamingContext
		}
		resolved := d.baseDN
		d.mu.Unlock()
		return rootDSEResult{baseDN: resolved}, nil
	})
	res, _ := val.(rootDSEResult)
	return res.baseDN, res.err
}

// DefaultDNSVerifier checks that an alias DNS name either equals canonicalHost,
// chains via CNAME to canonicalHost, or shares at least one resolved IP address.
// Definitive mismatches wrap ErrCSRValidation; transient DNS lookup errors do not.
type DefaultDNSVerifier struct {
	Resolver *net.Resolver
}

// VerifyHostDNS verifies that alias resolves consistently with canonicalHost.
func (v *DefaultDNSVerifier) VerifyHostDNS(ctx context.Context, alias, canonicalHost string) error {
	ctx = safeContext(ctx)
	a := normalizeFQDN(alias)
	c := normalizeFQDN(canonicalHost)
	if a == "" || c == "" {
		return fmt.Errorf("%w: alias and canonical host are required for DNS verification", ErrCSRValidation)
	}
	if a == c {
		return nil
	}

	var customResolver *net.Resolver
	if v != nil {
		customResolver = v.Resolver
	}
	for _, hop := range spn.ResolveCNAMEChainWithResolver(ctx, a, customResolver) {
		if strings.EqualFold(strings.TrimSuffix(hop, "."), c) {
			return nil
		}
	}

	resolver := customResolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	aliasIPs, err := resolver.LookupIPAddr(ctx, a)
	if err != nil {
		return fmt.Errorf("DNS lookup for alias %q failed: %w", a, err)
	}
	hostIPs, err := resolver.LookupIPAddr(ctx, c)
	if err != nil {
		return fmt.Errorf("DNS lookup for canonical host %q failed: %w", c, err)
	}
	if ipsOverlap(aliasIPs, hostIPs) {
		return nil
	}
	return fmt.Errorf("%w: DNS alias %q does not CNAME to or share an IP with %q", ErrCSRValidation, a, c)
}

func ipsOverlap(left, right []net.IPAddr) bool {
	for _, aip := range left {
		for _, hip := range right {
			if aip.IP.Equal(hip.IP) {
				return true
			}
		}
	}
	return false
}

// ValidatorConfig configures a Validator instance.
type ValidatorConfig struct {
	// Templates lists the allowed template identifiers (CNs and/or OIDs).
	// Pending requests for any other template are ignored untouched.
	Templates []string
	// AllowedDomains restricts derived DNS SANs to strict subdomains of these zones.
	AllowedDomains []string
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
	store     PendingRequestStore
	directory ComputerDirectory
	dns       DNSVerifier
	cfg       ValidatorConfig
	templates map[string]struct{}
	logger    *slog.Logger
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
	if len(normalizeAllowedDomains(cfg.AllowedDomains)) == 0 {
		return nil, errors.New("at least one allowed DNS domain is required")
	}
	if cfg.VerifyDNS && dnsVerifier == nil {
		dnsVerifier = &DefaultDNSVerifier{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = discardLogger
	}
	return &Validator{
		store:     store,
		directory: dir,
		dns:       dnsVerifier,
		cfg:       cfg,
		templates: tplSet,
		logger:    logger,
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
	pending, err := v.store.ListPending(ctx, cmp.Or(v.cfg.BatchLimit, DefaultValidatorBatchLimit))
	if err != nil {
		return stats, fmt.Errorf("fetch pending requests: %w", err)
	}
	stats.Scanned = len(pending)

	matched := make([]PendingRequest, 0, len(pending))
	for _, req := range pending {
		if !v.matchesTemplate(req.CertificateTemplate) {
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

	jobs := make(chan int, len(matched))
	for i := range matched {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for idx := range jobs {
				if ctx.Err() != nil {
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

func (v *Validator) matchesTemplate(tpl string) bool {
	_, ok := v.templates[strings.ToLower(strings.TrimSpace(tpl))]
	return ok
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
	_, sam, ok := ParseRequesterComputerSAM(req.RequesterName)
	if !ok {
		return CSRValidationResult{}, fmt.Errorf("%w: requester %q is not an AD computer account", ErrCSRValidation, req.RequesterName)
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

	allowedFQDNs := ExtractAllowedFQDNs(compInfo, SPNSANPolicy{
		AllowedDomains:                v.cfg.AllowedDomains,
		AllowedServiceClasses:         v.cfg.AllowedServiceClasses,
		IncludeAdditionalDNSHostNames: v.cfg.IncludeAdditionalDNSHostNames,
	})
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
			"requester", req.RequesterName,
			"err", err,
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
	if block, _ := pem.Decode(raw); block != nil && len(block.Bytes) > 0 {
		return block.Bytes, nil
	}
	cleaned := make([]byte, 0, len(raw))
	for _, b := range raw {
		if b != '\r' && b != '\n' && b != ' ' && b != '\t' {
			cleaned = append(cleaned, b)
		}
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(cleaned)))
	n, err := base64.StdEncoding.Decode(decoded, cleaned)
	if err != nil {
		return nil, fmt.Errorf("decode base64 CSR: %w", err)
	}
	return decoded[:n], nil
}
