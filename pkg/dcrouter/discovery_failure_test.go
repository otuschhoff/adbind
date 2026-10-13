package dcrouter

import (
	"context"
	"errors"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/dns"
)

type failedDiscoveryResolver struct {
	calls   int
	err     error
	records []*net.SRV
}

func (r *failedDiscoveryResolver) LookupSRV(ctx context.Context, _ string) (string, []*net.SRV, error) {
	r.calls++
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	return "", r.records, r.err
}
func (r *failedDiscoveryResolver) LookupHost(context.Context, string) ([]string, error) {
	if len(r.records) != 0 {
		return []string{"127.0.0.1"}, nil
	}
	return nil, errors.New("unexpected host lookup")
}

func (*failedDiscoveryResolver) LookupAddr(context.Context, string) ([]string, error) {
	return nil, errors.New("unexpected reverse lookup")
}

func (*failedDiscoveryResolver) GetServerTierManager() dns.ServerTierManager { return nil }

func TestDiscoveryFailuresAndCancellation(t *testing.T) {
	cause := errors.New("synthetic SRV failure")
	for _, role := range []string{"ldap", "kerberos"} {
		t.Run(role, func(t *testing.T) {
			r := &failedDiscoveryResolver{err: cause}
			lookup := discoverDCWithResolverContext
			fallback := "ldap://discovery.invalid:389"
			if role == "kerberos" {
				lookup = discoverKDCWithResolverContext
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
	if value, err := discoverKDCWithResolverContext(t.Context(), " ", nil); value != "" || err == nil {
		t.Fatalf("empty domain=%q %v", value, err)
	}
	if value, err := discoverKDCWithResolverContext(t.Context(), "discovery.invalid.", nil); value != "discovery.invalid:88" || err != nil {
		t.Fatalf("resolver unavailable fallback=%q %v", value, err)
	}
	if value, err := discoverKDCWithResolverContext(t.Context(), "discovery.invalid", &failedDiscoveryResolver{}); value != "" || err == nil {
		t.Fatalf("empty successful SRV became a KDC: %q %v", value, err)
	}
}

func TestSuccessfulDiscoveryMarksOnlyReachableService(t *testing.T) {
	for _, role := range []DCRole{DCRoleLDAP, DCRoleKRB} {
		t.Run(roleName(role), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			port := listener.Addr().(*net.TCPAddr).Port
			domain := "phase4-" + roleName(role) + "-" + strconv.Itoa(port) + ".invalid"
			resolver := &failedDiscoveryResolver{records: []*net.SRV{{Target: "127.0.0.1.", Port: uint16(port)}}}
			lookup := discoverDCWithResolverContext
			if role == DCRoleKRB {
				lookup = discoverKDCWithResolverContext
			}
			if value, err := lookup(t.Context(), domain, resolver); value == "" || err != nil {
				t.Fatalf("reachable discovery=%q %v", value, err)
			}
			router := GetDomainRouter(domain)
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

func TestHealthHooksRejectLateGenerationsAndUnsubscribe(t *testing.T) {
	r := NewRouter()
	now := time.Unix(100, 0)
	r.healthClock = func() time.Time { return now }
	r.healthJitter = func() float64 { return .5 }
	var snapshots []HealthSnapshot
	unsubscribe := r.OnHealth(func(snapshot HealthSnapshot) {
		if current := r.Health(snapshot.Host, snapshot.Role); current != snapshot {
			t.Error("hook did not observe published health")
		}
		snapshots = append(snapshots, snapshot)
	})
	r.OnHealth(nil)()
	attempt, _ := r.BeginAttempt("DC.TEST.", DCRoleLDAP)
	r.FinishAttempt(attempt, syscall.ECONNRESET)
	now = r.Health("dc.test", DCRoleLDAP).NextProbe
	probe, admitted := r.BeginAttempt("dc.test", DCRoleLDAP)
	if !admitted || !probe.probe {
		t.Fatal("recovery probe not admitted")
	}
	r.FinishAttempt(probe, context.Canceled)
	if _, admitted := r.BeginAttempt("dc.test", DCRoleLDAP); !admitted {
		t.Fatal("cancelled probe retained admission")
	}
	r.mu.Lock()
	r.invalidateHealthLocked("dc.test")
	r.mu.Unlock()
	r.FinishAttempt(probe, nil)
	if len(snapshots) != 1 || r.Health("dc.test", DCRoleLDAP).Status != HealthUnknown {
		t.Fatal("cancelled/stale outcomes published health")
	}
	unsubscribe()
	unsubscribe()
	fresh, _ := r.BeginAttempt("dc.test", DCRoleLDAP)
	r.FinishAttempt(fresh, nil)
	if len(snapshots) != 1 {
		t.Fatal("unsubscribed observer was invoked")
	}
}

func TestDiscoveryCancellationDoesNotEstablishRetryCooldown(t *testing.T) {
	r := NewRouter()
	ctx, cancel := context.WithCancel(t.Context())
	var calls int
	err := r.discover(ctx, func(ctx context.Context) error {
		calls++
		cancel()
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled discovery=%v", err)
	}
	if err := r.discover(t.Context(), func(context.Context) error { calls++; return nil }); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || r.discoveryErr != nil || r.discoveryNext.IsZero() {
		t.Fatalf("cancelled generation poisoned retry: calls=%d next=%v err=%v", calls, r.discoveryNext, r.discoveryErr)
	}
}
