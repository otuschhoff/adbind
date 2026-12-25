package pki

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"golang.org/x/sync/singleflight"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/pki/internal/spn"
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

	ctx = safeContext(ctx)
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("read RootDSE canceled: %w", err)
	}

	// Coalesce concurrent cold-start RootDSE reads across validator workers.
	type rootDSEResult struct {
		baseDN string
		err    error
	}
	val, _, _ := d.baseDNSF.Do("rootdse", func() (any, error) {
		// Re-check under the mutex in case a prior flight populated baseDN
		// right before this flight started.
		d.mu.Lock()
		if d.baseDN != "" {
			resolved := d.baseDN
			d.mu.Unlock()
			return rootDSEResult{baseDN: resolved}, nil
		}
		d.mu.Unlock()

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
