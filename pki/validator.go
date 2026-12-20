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

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/pki/internal/spn"
)

// DefaultValidatorBatchLimit is the default maximum number of pending CA
// requests processed per polling cycle.
const DefaultValidatorBatchLimit uint32 = 100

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
		ColumnNames: []string{
			"RequestID",
			"Request.RequesterName",
			"CertificateTemplate",
			"Request.RawRequest",
			"Request.RequestAttributes",
		},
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
	if len(vals) < 5 {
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

// ADComputerDirectory adapts an *adclient.Client to ComputerDirectory.
type ADComputerDirectory struct {
	Client *adclient.Client
}

// LookupComputer fetches the computer account's SPN and DNS attributes from AD.
func (d *ADComputerDirectory) LookupComputer(ctx context.Context, samAccountName string) (ComputerSPNInfo, error) {
	if d == nil || d.Client == nil {
		return ComputerSPNInfo{}, errors.New("AD client is required")
	}
	return FetchComputerSPNInfo(ctx, d.Client, samAccountName)
}

// DefaultDNSVerifier checks that an alias DNS name either equals canonicalHost,
// chains via CNAME to canonicalHost, or shares at least one resolved IP address.
type DefaultDNSVerifier struct {
	Resolver *net.Resolver
}

// VerifyHostDNS verifies that alias resolves consistently with canonicalHost.
func (v *DefaultDNSVerifier) VerifyHostDNS(ctx context.Context, alias, canonicalHost string) error {
	a := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(alias), "."))
	c := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(canonicalHost), "."))
	if a == "" || c == "" {
		return errors.New("alias and canonical host are required for DNS verification")
	}
	if a == c {
		return nil
	}

	for _, hop := range spn.ResolveCNAMEChain(ctx, a) {
		if strings.EqualFold(strings.TrimSuffix(hop, "."), c) {
			return nil
		}
	}

	resolver := v.Resolver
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
	for _, aip := range aliasIPs {
		for _, hip := range hostIPs {
			if aip.IP.Equal(hip.IP) {
				return nil
			}
		}
	}
	return fmt.Errorf("DNS alias %q does not CNAME to or share an IP with %q", a, c)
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
		logger = slog.New(slog.DiscardHandler)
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

// ProcessOnce fetches the current pending queue and evaluates every request
// matching the configured template(s).
func (v *Validator) ProcessOnce(ctx context.Context) (ValidationStats, error) {
	var stats ValidationStats
	pending, err := v.store.ListPending(ctx, cmp.Or(v.cfg.BatchLimit, DefaultValidatorBatchLimit))
	if err != nil {
		return stats, fmt.Errorf("fetch pending requests: %w", err)
	}
	stats.Scanned = len(pending)

	for _, req := range pending {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return stats, fmt.Errorf("validation interrupted: %w", ctxErr)
		}
		if !v.matchesTemplate(req.CertificateTemplate) {
			stats.Skipped++
			continue
		}
		v.handleRequest(ctx, req, &stats)
	}
	return stats, nil
}

func (v *Validator) matchesTemplate(tpl string) bool {
	_, ok := v.templates[strings.ToLower(strings.TrimSpace(tpl))]
	return ok
}

func (v *Validator) handleRequest(ctx context.Context, req PendingRequest, stats *ValidationStats) {
	result, err := v.evaluateRequest(ctx, req)
	if err != nil {
		if errors.Is(err, ErrCSRValidation) {
			v.handleViolation(ctx, req, err.Error(), stats)
			return
		}
		stats.Errors++
		v.logger.Error("transient error evaluating pending request; leaving pending",
			"request_id", req.RequestID,
			"requester", req.RequesterName,
			"template", req.CertificateTemplate,
			"err", err,
		)
		return
	}
	v.handleApproval(ctx, req, result, stats)
}

func (v *Validator) evaluateRequest(ctx context.Context, req PendingRequest) (CSRValidationResult, error) {
	_, sam, ok := ParseRequesterComputerSAM(req.RequesterName)
	if !ok {
		return CSRValidationResult{}, fmt.Errorf("%w: requester %q is not an AD computer account", ErrCSRValidation, req.RequesterName)
	}

	compInfo, err := v.directory.LookupComputer(ctx, sam)
	if err != nil {
		if errors.Is(err, ErrComputerNotFound) {
			return CSRValidationResult{}, fmt.Errorf("%w: computer account %q not found in AD", ErrCSRValidation, sam)
		}
		return CSRValidationResult{}, fmt.Errorf("lookup computer %q: %w", sam, err)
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
			if dnsErr := v.dns.VerifyHostDNS(ctx, dnsName, compInfo.DNSHostName); dnsErr != nil {
				return CSRValidationResult{}, fmt.Errorf("%w: DNS verification failed for %q: %w", ErrCSRValidation, dnsName, dnsErr)
			}
		}
	}
	return res, nil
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
	// DER SEQUENCE starts with tag 0x30.
	if raw[0] == 0x30 {
		return raw, nil
	}
	if block, _ := pem.Decode(raw); block != nil && len(block.Bytes) > 0 {
		return block.Bytes, nil
	}
	cleaned := strings.NewReplacer("\r", "", "\n", "", " ", "", "\t", "").Replace(string(raw))
	decoded, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("decode base64 CSR: %w", err)
	}
	return decoded, nil
}
