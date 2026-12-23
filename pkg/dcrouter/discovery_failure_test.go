package dcrouter

import (
	"context"
	"errors"
	"math"
	"net"
	"strconv"
	"testing"

	"github.com/otuschhoff/adbind/internal/dcroute"
	"github.com/otuschhoff/adbind/pkg/dns"
)

type failedDiscoveryResolver struct {
	calls       int
	err         error
	records     []*net.SRV
	afterLookup func()
}

func (r *failedDiscoveryResolver) LookupSRV(ctx context.Context, _ string) (string, []*net.SRV, error) {
	r.calls++
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if r.afterLookup != nil {
		r.afterLookup()
	}
	return "", r.records, r.err
}

func (r *failedDiscoveryResolver) LookupHost(context.Context, string) ([]string, error) {
	if len(r.records) != 0 {
		return []string{"127.0.0.1"}, nil
	}
	return nil, errors.New("unexpected host lookup")
}

type defaultDomainResolver struct {
	failedDiscoveryResolver
	domain string
}

func (*defaultDomainResolver) PrimaryDomain() string { return "primary.invalid" }

func (r *defaultDomainResolver) SetDefaultLookupDomain(domain string) {
	r.domain = domain
}

// Embedding the old contract exposes its tier getter but not the new setter.
type legacyDiscoveryResolver struct {
	dns.Resolver
}

func (legacyDiscoveryResolver) PrimaryDomain() string { return "primary.invalid" }

func TestSetPrimaryLookupDomainUsesOptionalSetter(t *testing.T) {
	resolver := &defaultDomainResolver{}
	setPrimaryLookupDomain(resolver, "trusted.invalid")
	if resolver.domain != "" {
		t.Fatalf("trusted domain spoiled default lookup domain: %q", resolver.domain)
	}
	setPrimaryLookupDomain(resolver, "Primary.invalid")
	if resolver.domain != "Primary.invalid" {
		t.Fatalf("primary domain not propagated: %q", resolver.domain)
	}
	setPrimaryLookupDomain(&failedDiscoveryResolver{}, "primary.invalid")

	tiers := dns.NewServerTierManager(nil, 0)
	legacy := legacyDiscoveryResolver{
		Resolver: dns.NewResolver(nil, nil, tiers, &dns.Config{}),
	}
	setPrimaryLookupDomain(legacy, "Primary.invalid")
	_, _, reason := tiers.LookupPlanWithReason("unmatched.invalid")
	if reason.MatchedDomain != "primary.invalid" {
		t.Fatalf("legacy primary domain not propagated: %q", reason.MatchedDomain)
	}
}

func TestDiscoveryFailuresAndCancellation(t *testing.T) {
	cause := errors.New("synthetic SRV failure")
	for _, role := range []string{"ldap", "kerberos"} {
		t.Run(role, func(t *testing.T) {
			r := &failedDiscoveryResolver{err: cause}
			routing := NewOwner(nil)
			lookup := routing.discoverDCWithResolverContext
			fallback := "ldap://discovery.invalid:389"
			if role == "kerberos" {
				lookup = routing.discoverKDCWithResolverContext
				fallback = "discovery.invalid:88"
			}
			result, err := lookup(t.Context(), "discovery.invalid", r)
			if result != fallback || !errors.Is(err, cause) || r.calls != 1 {
				t.Fatalf("fallback lost cause: %q %v calls=%d", result, err, r.calls)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			_, err = lookup(ctx, "discovery.invalid", r)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("discovery hid cancellation: %v", err)
			}
		})
	}
}

func TestKDCDiscoveryEmptyAndUnavailableResolver(t *testing.T) {
	routing := NewOwner(nil)
	if value, err := routing.discoverKDCWithResolverContext(t.Context(), " ", nil); value != "" || err == nil {
		t.Fatalf("empty domain=%q %v", value, err)
	}
	if value, err := routing.discoverKDCWithResolverContext(t.Context(), "discovery.invalid.", nil); value != "discovery.invalid:88" || err != nil {
		t.Fatalf("resolver unavailable fallback=%q %v", value, err)
	}
	if value, err := routing.discoverKDCWithResolverContext(t.Context(), "discovery.invalid", &failedDiscoveryResolver{}); value != "" || err == nil {
		t.Fatalf("empty successful SRV became a KDC: %q %v", value, err)
	}
}

func TestSuccessfulDiscoveryMarksOnlyReachableService(t *testing.T) {
	for _, role := range []DCRole{DCRoleLDAP, DCRoleKRB} {
		t.Run(dcroute.RoleName(role), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := listener.Close(); err != nil {
					t.Errorf("close: %v", err)
				}
			}()
			addr, ok := listener.Addr().(*net.TCPAddr)
			if !ok {
				t.Fatalf("expected a valid TCP listener address, got %v", listener.Addr())
			}
			port := addr.Port
			if port < 1 || port > math.MaxUint16 {
				t.Fatalf("expected a valid TCP listener address, got %v", addr)
				return
			}
			domain := "phase4-" + dcroute.RoleName(role) + "-" + strconv.Itoa(port) + ".invalid"
			record := &net.SRV{Target: "127.0.0.1.", Port: uint16(port)}
			resolver := &failedDiscoveryResolver{records: []*net.SRV{nil, record, record, nil}}
			routing := NewOwner(nil)
			lookup := routing.discoverDCWithResolverContext
			if role == DCRoleKRB {
				lookup = routing.discoverKDCWithResolverContext
			}
			if value, err := lookup(t.Context(), domain, resolver); value == "" || err != nil {
				t.Fatalf("reachable discovery=%q %v", value, err)
			}
			router := routing.GetDomainRouter(domain)
			dc, found := router.GetDCWithRole(role)
			if !found || dc.FQDN != "127.0.0.1" || !dc.HasRole(role) {
				t.Fatalf("discovered service not routed: %+v found=%t", dc, found)
			}
			other := DCRoleLDAP
			if role == DCRoleLDAP {
				other = DCRoleKRB
			}
			if _, found := router.GetDCWithRole(other); found {
				t.Fatal("TCP check inferred unrelated service capability")
			}
		})
	}
}

func TestDiscoveryRejectsNilSRVRecords(t *testing.T) {
	for _, role := range []string{"ldap", "kerberos"} {
		for _, records := range [][]*net.SRV{{nil}, {nil, nil}} {
			t.Run(role+"/"+strconv.Itoa(len(records)), func(t *testing.T) {
				routing := NewOwner(nil)
				lookup := routing.discoverDCWithResolverContext
				fallback := "ldap://nil-records.invalid:389"
				if role == "kerberos" {
					lookup, fallback = routing.discoverKDCWithResolverContext, ""
				}
				value, err := lookup(t.Context(), "nil-records.invalid", &failedDiscoveryResolver{records: records})
				if value != fallback || err == nil {
					t.Fatalf("invalid SRV response appeared successful: %q %v", value, err)
				}
			})
		}
	}
}

func TestDiscoveryPreconditions(t *testing.T) {
	for _, role := range []string{"ldap", "kerberos"} {
		t.Run(role, func(t *testing.T) {
			routing := NewOwner(nil)
			lookup := routing.discoverDCWithResolverContext
			fallback := "ldap://preconditions.invalid:389"
			if role == "kerberos" {
				lookup, fallback = routing.discoverKDCWithResolverContext, "preconditions.invalid:88"
			}
			if value, err := lookup(t.Context(), "  ", nil); value != "" || err == nil {
				t.Fatalf("empty domain accepted: %q %v", value, err)
			}
			if value, err := lookup(t.Context(), " preconditions.invalid. ", nil); value != fallback || err != nil {
				t.Fatalf("unavailable resolver fallback: %q %v", value, err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if value, err := lookup(ctx, "preconditions.invalid", nil); value != "" || !errors.Is(err, context.Canceled) {
				t.Fatalf("unavailable resolver hid cancellation: %q %v", value, err)
			}
			resolver := &failedDiscoveryResolver{}
			if value, err := lookup(ctx, "preconditions.invalid", resolver); value != "" || !errors.Is(err, context.Canceled) || resolver.calls != 0 {
				t.Fatalf("cancelled discovery performed a lookup: %q %v calls=%d", value, err, resolver.calls)
			}
		})
	}
}
