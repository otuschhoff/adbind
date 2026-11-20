package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
)

type fixtureResolver struct {
	srv         func(context.Context, string) ([]*net.SRV, error)
	host        func(context.Context, string) ([]string, error)
	mu          sync.Mutex
	invalidated []string
}

func (resolver *fixtureResolver) LookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	records, err := resolver.srv(ctx, name)
	return "", records, err
}

func (resolver *fixtureResolver) LookupHost(ctx context.Context, name string) ([]string, error) {
	if resolver.host != nil {
		return resolver.host(ctx, name)
	}
	return []string{"192.0.2.1", "2001:db8::1"}, ctx.Err()
}

func (resolver *fixtureResolver) Invalidate(name string) {
	resolver.mu.Lock()
	resolver.invalidated = append(resolver.invalidated, name)
	resolver.mu.Unlock()
}

func fixtureSRV(host string, port uint16) *net.SRV {
	return &net.SRV{Target: host + ".", Port: port, Weight: 1}
}

func fixtureLocator(t *testing.T, options Options) *Locator {
	t.Helper()
	if options.Domain == "" {
		options.Domain = "example.test"
	}
	locator, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := locator.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return locator
}

func awaitCondition(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition did not complete")
		}
		runtime.Gosched()
	}
}

func TestConstructorIsExplicitAndInert(t *testing.T) {
	var calls atomic.Int32
	resolver := &fixtureResolver{srv: func(context.Context, string) ([]*net.SRV, error) {
		calls.Add(1)
		return nil, errors.New("unexpected lookup")
	}}
	locator := fixtureLocator(t, Options{Domain: " EXAMPLE.TEST. ", Site: "HQ", Resolver: resolver})
	if calls.Load() != 0 || locator.domain != "example.test" || locator.site != "hq" {
		t.Fatal("constructor performed work or failed normalization")
	}
	owned := fixtureLocator(t, Options{DNSServers: []string{"[2001:db8::53]:5353"}, DialContext: func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("unexpected dial")
	}})
	if calls.Load() != 0 {
		t.Fatal("DNS constructor dialed")
	}
	if err := owned.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, options := range []Options{
		{},
		{Domain: "bad..test", Resolver: resolver},
		{Domain: "example.test", Site: "bad.site", Resolver: resolver},
		{Domain: "example.test", Resolver: resolver, DNSServers: []string{"127.0.0.1"}},
		{Domain: "example.test", Resolver: resolver, CacheMaxEntries: 1},
		{Domain: "example.test", Resolver: resolver, MaxControllers: MaxControllers + 1},
		{Domain: "example.test", Resolver: resolver, MaxControllers: -1},
		{Domain: "example.test", DNSServers: []string{"host:bad"}},
		{Domain: "example.test", DNSServers: []string{"127.0.0.1:0"}},
		{Domain: "example.test", DNSServers: []string{""}},
		{Domain: "example.test", DNSServers: []string{"127.0.0.1"}, FallbackDelay: -1},
		{Domain: "example.test", DNSServers: []string{"127.0.0.1"}, FallbackDelay: LookupTimeout},
		{Domain: "example.test", DNSServers: []string{"127.0.0.1"}, CacheMaxBytes: 1},
		{Domain: "example.test", DNSServers: []string{"127.0.0.1"}, CacheMaxEntries: -1},
	} {
		if _, err := New(options); !errors.Is(err, ErrInvalidOptions) {
			t.Fatalf("invalid options accepted: %+v: %v", options, err)
		}
	}
	if _, err := New(Options{Domain: "example.test", DNSServers: make([]string, MaxDNSServers+1)}); !errors.Is(err, ErrCapacity) {
		t.Fatalf("DNS tier silently truncated: %v", err)
	}
}

func TestSRVSitePortsRolesAndOwnedSnapshots(t *testing.T) {
	resolver := &fixtureResolver{srv: func(_ context.Context, name string) ([]*net.SRV, error) {
		switch {
		case strings.HasPrefix(name, "_kerberos"):
			return []*net.SRV{fixtureSRV("dc1.example.test", 1389)}, nil
		case strings.Contains(name, ".hq._sites."):
			return []*net.SRV{{Target: "dc2.example.test.", Port: 389, Weight: 20}}, nil
		default:
			return []*net.SRV{
				{Target: "DC1.EXAMPLE.TEST.", Port: 1389, Priority: 10, Weight: 1},
				{Target: "dc2.example.test.", Port: 389, Priority: 20, Weight: 9},
				{Target: "dc1.example.test.", Port: 2389, Priority: 1, Weight: 6},
			}, nil
		}
	}}
	locator := fixtureLocator(t, Options{Resolver: resolver, Site: "HQ"})
	result, err := locator.Locate(t.Context(), Request{})
	if err != nil || len(result.Candidates) != 3 || len(result.Issues) != 0 {
		t.Fatalf("locate: %+v, %v", result, err)
	}
	if first := result.Candidates[0]; first.FQDN != "dc2.example.test" || !first.LocalSite || first.Priority != 0 || first.Weight != 20 {
		t.Fatalf("site policy or advertised metadata lost: %+v", first)
	}
	ports := make([]uint16, 0, 3)
	var ldap Endpoint
	for _, endpoint := range result.Candidates {
		ports = append(ports, endpoint.Port)
		if endpoint.Role != RoleLDAP || len(endpoint.Addresses) != 2 || !endpoint.Addresses[0].Is4() || !endpoint.Addresses[1].Is6() {
			t.Fatalf("role/address family lost: %+v", endpoint)
		}
		if endpoint.Port == 1389 {
			ldap = endpoint
		}
	}
	slices.Sort(ports)
	if !slices.Equal(ports, []uint16{389, 1389, 2389}) {
		t.Fatal("SRV ports lost", ports)
	}
	krb, err := locator.Locate(t.Context(), Request{Role: RoleKerberos})
	if err != nil || len(krb.Candidates) != 1 || krb.Candidates[0].Role != RoleKerberos {
		t.Fatalf("Kerberos discovery: %+v %v", krb, err)
	}
	token, err := locator.BeginAttempt(ldap)
	if err != nil {
		t.Fatal(err)
	}
	if finishErr := locator.FinishAttempt(token, syscall.ECONNREFUSED); finishErr != nil {
		t.Fatal(finishErr)
	}
	if _, beginErr := locator.BeginAttempt(ldap); !errors.Is(beginErr, ErrBackoff) {
		t.Fatalf("backoff missing: %v", beginErr)
	}
	if finishErr := locator.FinishAttempt(token, nil); !errors.Is(finishErr, ErrInvalidAttempt) {
		t.Fatal("token reused", finishErr)
	}
	if finishErr := locator.FinishAttempt(Attempt{}, nil); !errors.Is(finishErr, ErrInvalidAttempt) {
		t.Fatal("zero token accepted")
	}
	krb, err = locator.Snapshot(RoleKerberos)
	if err != nil || krb.Candidates[0].Health.Status != HealthUnknown {
		t.Fatalf("LDAP poisoned Kerberos health: %+v %v", krb, err)
	}
	result.Candidates[0].Addresses[0] = netip.MustParseAddr("203.0.113.99")
	again, err := locator.Snapshot(RoleLDAP)
	if err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range again.Candidates {
		if endpoint.Addresses[0] == netip.MustParseAddr("203.0.113.99") {
			t.Fatal("caller mutated owned state")
		}
	}
	if _, err := locator.Snapshot(RoleDNS); !errors.Is(err, ErrInvalidOptions) {
		t.Fatal("invalid snapshot role accepted")
	}
}

func TestOwnersCancellationAndObserverIsolation(t *testing.T) {
	entered := make(chan struct{})
	var events atomic.Int32
	first := fixtureLocator(t, Options{Domain: "first.test", Hooks: observe.Hooks{Observe: func(_ context.Context, event observe.Event) {
		if event.Operation != "discovery.locate" || (event.Outcome != observe.Canceled && event.Outcome != observe.Failed) {
			t.Error("unexpected first-owner event", event)
		}
		events.Add(1)
	}}, Resolver: &fixtureResolver{srv: func(ctx context.Context, name string) ([]*net.SRV, error) {
		if !strings.HasSuffix(name, ".first.test") {
			t.Error("domain bleed", name)
		}
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}}})
	second := fixtureLocator(t, Options{Domain: "second.test", Resolver: &fixtureResolver{srv: func(_ context.Context, name string) ([]*net.SRV, error) {
		if !strings.HasSuffix(name, ".second.test") {
			t.Error("domain bleed", name)
		}
		return []*net.SRV{fixtureSRV("dc.second.test", 389)}, nil
	}}})
	result := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	go func() { _, err := first.Locate(ctx, Request{}); result <- err }()
	<-entered
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := first.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Locate(t.Context(), Request{}); !errors.Is(err, ErrClosed) {
		// Closed calls also emit a Failed observation.
		t.Fatal("closed admission", err)
	}
	got, err := second.Locate(t.Context(), Request{})
	if err != nil || len(got.Candidates) != 1 || got.Candidates[0].FQDN != "dc.second.test" {
		t.Fatalf("closing first owner affected second: %+v %v", got, err)
	}
	if events.Load() != 2 {
		t.Fatal("observer state bleed", events.Load())
	}
}

func TestSharedDiscoveryKeepsSurvivorAndJoinsLastWaiter(t *testing.T) {
	release := make(chan struct{})
	var lookups atomic.Int32
	locator := fixtureLocator(t, Options{Resolver: &fixtureResolver{srv: func(ctx context.Context, _ string) ([]*net.SRV, error) {
		lookups.Add(1)
		select {
		case <-release:
			return []*net.SRV{fixtureSRV("dc.example.test", 389)}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}})
	first, cancel := context.WithCancel(t.Context())
	errorsOut := make(chan error, 2)
	go func() { _, err := locator.Locate(first, Request{}); errorsOut <- err }()
	go func() { _, err := locator.Locate(t.Context(), Request{}); errorsOut <- err }()
	awaitCondition(t, func() bool { _, waiters := locator.calls.Snapshot(); return waiters == 2 })
	cancel()
	if err := <-errorsOut; !errors.Is(err, context.Canceled) {
		t.Fatal("canceled waiter", err)
	}
	close(release)
	if err := <-errorsOut; err != nil {
		t.Fatal("surviving waiter", err)
	}
	if lookups.Load() != 1 {
		t.Fatal("discovery was not coalesced", lookups.Load())
	}
}

func TestRetirementAndAddressChangeFenceHealth(t *testing.T) {
	host, address := "dc1.example.test", "192.0.2.1"
	resolver := &fixtureResolver{
		srv:  func(context.Context, string) ([]*net.SRV, error) { return []*net.SRV{fixtureSRV(host, 389)}, nil },
		host: func(context.Context, string) ([]string, error) { return []string{address}, nil },
	}
	locator := fixtureLocator(t, Options{Resolver: resolver})
	first, err := locator.Locate(t.Context(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	old := first.Candidates[0]
	late, err := locator.BeginAttempt(old)
	if err != nil {
		t.Fatal(err)
	}
	host = "dc2.example.test"
	second, err := locator.Locate(t.Context(), Request{Refresh: true})
	if err != nil {
		t.Fatal(err)
	}
	if finishErr := locator.FinishAttempt(late, nil); finishErr != nil {
		t.Fatal(finishErr)
	}
	if second.Candidates[0].Health.Status != HealthUnknown {
		t.Fatal("retired generation poisoned replacement")
	}
	if _, beginErr := locator.BeginAttempt(old); !errors.Is(beginErr, ErrUnknownEndpoint) {
		t.Fatal("retired endpoint admitted", beginErr)
	}
	beforeChange := second.Candidates[0]
	late, err = locator.BeginAttempt(beforeChange)
	if err != nil {
		t.Fatal(err)
	}
	address = "2001:db8::2"
	third, err := locator.Locate(t.Context(), Request{Refresh: true})
	if err != nil {
		t.Fatal(err)
	}
	if finishErr := locator.FinishAttempt(late, syscall.ECONNRESET); finishErr != nil {
		t.Fatal(finishErr)
	}
	current, err := locator.Snapshot(RoleLDAP)
	if err != nil || current.Candidates[0].Health.Status != HealthUnknown {
		t.Fatalf("old IP evidence survived replacement: %+v %v", current, err)
	}
	if _, beginErr := locator.BeginAttempt(beforeChange); !errors.Is(beginErr, ErrUnknownEndpoint) {
		t.Fatal("stale address snapshot admitted", beginErr)
	}
	token, err := locator.BeginAttempt(third.Candidates[0])
	if err != nil {
		t.Fatal(err)
	}
	other := fixtureLocator(t, Options{Resolver: resolver})
	if finishErr := other.FinishAttempt(token, nil); !errors.Is(finishErr, ErrInvalidAttempt) {
		t.Fatal("foreign token accepted")
	}
	if finishErr := locator.FinishAttempt(token, nil); finishErr != nil {
		t.Fatal("foreign rejection consumed real token", finishErr)
	}
	resolver.srv = func(context.Context, string) ([]*net.SRV, error) { return nil, &net.DNSError{IsNotFound: true} }
	if _, locateErr := locator.Locate(t.Context(), Request{Refresh: true}); locateErr == nil {
		t.Fatal("negative discovery hid failure")
	}
	current, err = locator.Snapshot(RoleLDAP)
	if err != nil || len(current.Candidates) != 0 {
		t.Fatalf("negative discovery retained retired routes: %+v %v", current, err)
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	if !slices.Contains(resolver.invalidated, "dc2.example.test") || !slices.Contains(resolver.invalidated, "_ldap._tcp.dc._msdcs.example.test") {
		t.Fatal("refresh omitted SRV/host invalidation", resolver.invalidated)
	}
}

func TestCloseReportsUncooperativeBorrowerAndCanFinishDrain(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	locator := fixtureLocator(t, Options{Resolver: &fixtureResolver{srv: func(context.Context, string) ([]*net.SRV, error) {
		close(entered)
		<-release
		return []*net.SRV{fixtureSRV("dc.example.test", 389)}, nil
	}}})
	done := make(chan error, 1)
	go func() { _, err := locator.Locate(t.Context(), Request{}); done <- err }()
	<-entered
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := locator.Close(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("uncooperative work disappeared", err)
	}
	close(release)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal("operation lost owner cancellation", err)
	}
	if err := locator.Close(ctx); err != nil {
		t.Fatal("repeat close failed after full drain", err)
	}
}

func TestSingleBudgetAndCallerCancellation(t *testing.T) {
	var firstDeadline time.Time
	resolver := &fixtureResolver{
		srv: func(ctx context.Context, _ string) ([]*net.SRV, error) {
			firstDeadline, _ = ctx.Deadline()
			if firstDeadline.IsZero() || time.Until(firstDeadline) > LookupTimeout {
				t.Error("missing or excessive operation budget")
			}
			return []*net.SRV{fixtureSRV("dc.example.test", 389)}, nil
		},
		host: func(ctx context.Context, _ string) ([]string, error) {
			deadline, _ := ctx.Deadline()
			if !deadline.Equal(firstDeadline) {
				t.Error("address lookup received a new total budget")
			}
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	locator := fixtureLocator(t, Options{Resolver: resolver})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, err := locator.Locate(ctx, Request{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("caller deadline lost", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("canceled workers not joined promptly")
	}
}

func TestProbeHintsRemainOptionalAndValidated(t *testing.T) {
	for _, test := range []struct {
		name string
		hint SiteHint
		err  error
		want string
	}{
		{"site", SiteHint{Domain: "EXAMPLE.TEST.", ClientSite: "HQ"}, nil, "hq"},
		{"foreign", SiteHint{Domain: "foreign.test", ClientSite: "hq"}, nil, ""},
		{"invalid", SiteHint{ClientSite: "bad.site"}, nil, ""},
		{"outage", SiteHint{}, syscall.ECONNREFUSED, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			var siteQueries int
			locator := fixtureLocator(t, Options{Resolver: &fixtureResolver{srv: func(_ context.Context, name string) ([]*net.SRV, error) {
				if strings.Contains(name, "._sites.") {
					siteQueries++
					return nil, &net.DNSError{IsNotFound: true}
				}
				return []*net.SRV{fixtureSRV("dc.example.test", 1389)}, nil
			}}, Probe: func(ctx context.Context, endpoint Endpoint) (SiteHint, error) {
				deadline, _ := ctx.Deadline()
				if deadline.IsZero() || time.Until(deadline) > siteProbeTimeout || endpoint.Port != 1389 || len(endpoint.Addresses) != 2 {
					t.Error("unbounded probe or altered endpoint", endpoint)
				}
				return test.hint, test.err
			}})
			result, err := locator.Locate(t.Context(), Request{})
			if err != nil || len(result.Candidates) != 1 || result.Site != test.want || len(result.Issues) == 0 {
				t.Fatalf("optional hint changed primary result: %+v %v", result, err)
			}
			if (siteQueries != 0) != (test.want != "") {
				t.Fatal("unvalidated hint used in DNS")
			}
		})
	}
}

func TestRefreshReprobesInferredSiteButKeepsExplicitSite(t *testing.T) {
	for _, fixed := range []bool{false, true} {
		t.Run(fmt.Sprint(fixed), func(t *testing.T) {
			var probes atomic.Int32
			var queries []string
			options := Options{Resolver: &fixtureResolver{srv: func(_ context.Context, name string) ([]*net.SRV, error) {
				queries = append(queries, name)
				return []*net.SRV{fixtureSRV("dc.example.test", 389)}, nil
			}}, Probe: func(context.Context, Endpoint) (SiteHint, error) {
				site := "first"
				if probes.Add(1) > 1 {
					site = "second"
				}
				return SiteHint{ClientSite: site}, nil
			}}
			if fixed {
				options.Site = "fixed"
			}
			locator := fixtureLocator(t, options)
			if _, err := locator.Locate(t.Context(), Request{}); err != nil {
				t.Fatal(err)
			}
			refreshed, err := locator.Locate(t.Context(), Request{Refresh: true})
			if err != nil {
				t.Fatal(err)
			}
			want, count := "second", int32(2)
			if fixed {
				want, count = "fixed", 0
			}
			if refreshed.Site != want || probes.Load() != count ||
				!slices.Contains(queries, serviceName("example.test", want, RoleLDAP)) {
				t.Fatalf("refresh site policy: %+v probes=%d queries=%v", refreshed, probes.Load(), queries)
			}
		})
	}
}

func TestLateProtectionEvidenceSurvivesNewerHealth(t *testing.T) {
	locator := fixtureLocator(t, Options{Resolver: &fixtureResolver{srv: func(context.Context, string) ([]*net.SRV, error) {
		return []*net.SRV{fixtureSRV("dc.example.test", 389)}, nil
	}}})
	result, err := locator.Locate(t.Context(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	older, err := locator.BeginAttempt(result.Candidates[0])
	if err != nil {
		t.Fatal(err)
	}
	newer, err := locator.BeginAttempt(result.Candidates[0])
	if err != nil {
		t.Fatal(err)
	}
	if finishErr := locator.FinishAttempt(newer, nil); finishErr != nil {
		t.Fatal(finishErr)
	}
	if finishErr := locator.FinishAttempt(older, errors.Join(ErrProtection, context.DeadlineExceeded)); finishErr != nil {
		t.Fatal(finishErr)
	}
	result, err = locator.Snapshot(RoleLDAP)
	if err != nil || result.ProtectionRevision != 1 || result.Candidates[0].Health.Status != HealthHealthy {
		t.Fatalf("late protection lost or newer health overwritten: %+v %v", result, err)
	}
}

func TestNormalizedRecordsAndCombinedLimits(t *testing.T) {
	locator := fixtureLocator(t, Options{Resolver: &fixtureResolver{srv: func(context.Context, string) ([]*net.SRV, error) {
		return nil, errors.New("normalization must not perform I/O")
	}}})
	normalized, err := locator.records([]*net.SRV{
		{Target: "dc.example.test.", Port: 389, Priority: 5, Weight: 1},
		{Target: "dc.example.test.", Port: 389, Priority: 1, Weight: 4},
		{Target: "DC.EXAMPLE.TEST.", Port: 389, Priority: 1, Weight: 4},
		{Target: "dc.example.test.", Port: 389, Priority: 1, Weight: 3},
		{Target: "dc.example.test.", Port: 1389, Weight: 0},
	}, RoleLDAP, false)
	if err != nil || len(normalized) != 2 || normalized[0].Priority != 1 || normalized[0].Weight != 7 || normalized[1].Port != 1389 || normalized[1].Weight != 0 {
		t.Fatalf("duplicate priorities/weights/ports corrupted: %+v %v", normalized, err)
	}
	if _, err := locator.records([]*net.SRV{
		{Target: "dc.example.test.", Port: 389, Weight: 65535},
		{Target: "dc.example.test.", Port: 389, Weight: 1},
	}, RoleLDAP, false); !errors.Is(err, ErrCapacity) {
		t.Fatal("aggregate weight overflow", err)
	}
	if _, err := locator.records([]*net.SRV{{Target: "."}, fixtureSRV("dc.example.test", 389)}, RoleLDAP, false); err == nil {
		t.Fatal("mixed service-unavailable target accepted")
	}
	limited := fixtureLocator(t, Options{Site: "hq", MaxControllers: 1, Resolver: &fixtureResolver{srv: func(_ context.Context, name string) ([]*net.SRV, error) {
		host := "dc.example.test"
		if strings.Contains(name, "._sites.") {
			host = "local.example.test"
		}
		return []*net.SRV{fixtureSRV(host, 389)}, nil
	}}})
	if _, err := limited.Locate(t.Context(), Request{}); !errors.Is(err, ErrCapacity) {
		t.Fatal("combined site/domain silently truncated", err)
	}
	partial := fixtureLocator(t, Options{MaxControllers: 2, Resolver: &fixtureResolver{
		srv: func(context.Context, string) ([]*net.SRV, error) {
			return []*net.SRV{fixtureSRV("good.test", 389), fixtureSRV("excess.test", 389)}, nil
		},
		host: func(_ context.Context, host string) ([]string, error) {
			if host == "good.test" {
				return []string{"192.0.2.1"}, nil
			}
			return make([]string, MaxAddresses+1), nil
		},
	}})
	if _, err := partial.Locate(t.Context(), Request{}); !errors.Is(err, ErrCapacity) {
		t.Fatal("partial capacity error hidden behind another endpoint", err)
	}
}

func TestOptionalSiteCannotHideCapacityFailures(t *testing.T) {
	for _, responseLimit := range []bool{false, true} {
		t.Run(fmt.Sprint(responseLimit), func(t *testing.T) {
			locator := fixtureLocator(t, Options{Site: "hq", MaxControllers: 2, Resolver: &fixtureResolver{
				srv: func(_ context.Context, name string) ([]*net.SRV, error) {
					if !strings.Contains(name, "._sites.") {
						return []*net.SRV{fixtureSRV("dc.example.test", 389)}, nil
					}
					if responseLimit {
						return []*net.SRV{fixtureSRV("a.test", 389), fixtureSRV("b.test", 389), fixtureSRV("c.test", 389)}, nil
					}
					return []*net.SRV{fixtureSRV("local.example.test", 389)}, nil
				},
				host: func(_ context.Context, name string) ([]string, error) {
					if name == "local.example.test" {
						return make([]string, MaxAddresses+1), nil
					}
					return []string{"192.0.2.1"}, nil
				},
			}})
			if _, err := locator.Locate(t.Context(), Request{}); !errors.Is(err, ErrCapacity) {
				t.Fatal("optional site hid a capacity refusal", err)
			}
		})
	}
}

func TestOnlyAuthoritativeAbsenceRetiresAndPreservesErrorChains(t *testing.T) {
	notFound := &net.DNSError{Err: "missing", IsNotFound: true}
	for _, test := range []struct {
		name    string
		err     error
		retired bool
	}{
		{"dns-negative", notFound, true},
		{"wrapped-negative", fmt.Errorf("lookup: %w", notFound), true},
		{"sentinel", ErrNotFound, true},
		{"wrapped-sentinel", fmt.Errorf("lookup: %w", ErrNotFound), true},
		{"mixed", errors.Join(notFound, syscall.ECONNREFUSED), false},
		{"temporary", &net.DNSError{IsNotFound: true, IsTemporary: true}, false},
		{"timeout", &net.DNSError{IsNotFound: true, IsTimeout: true}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			fail := false
			locator := fixtureLocator(t, Options{Resolver: &fixtureResolver{srv: func(context.Context, string) ([]*net.SRV, error) {
				if fail {
					return nil, test.err
				}
				return []*net.SRV{fixtureSRV("dc.example.test", 389)}, nil
			}}})
			if _, err := locator.Locate(t.Context(), Request{}); err != nil {
				t.Fatal(err)
			}
			fail = true
			if _, err := locator.Locate(t.Context(), Request{Refresh: true}); err == nil ||
				!errors.Is(err, test.err) || (test.retired && !errors.Is(err, ErrNotFound)) {
				t.Fatal("negative discovery lost category/cause", err)
			}
			snapshot, err := locator.Snapshot(RoleLDAP)
			if err != nil || (len(snapshot.Candidates) == 0) != test.retired {
				t.Fatalf("absence/outage ownership conflated: %+v %v", snapshot, err)
			}
		})
	}
}

type resolverWithoutInvalidation struct{ Resolver }

func TestCapacityMalformedDataAndBorrowedRefresh(t *testing.T) {
	for _, test := range []struct {
		name    string
		records []*net.SRV
		host    []string
		want    error
	}{
		{"records", []*net.SRV{fixtureSRV("a.test", 389), fixtureSRV("b.test", 389)}, nil, ErrCapacity},
		{"empty", nil, nil, ErrNotFound},
		{"unavailable", []*net.SRV{{Target: "."}}, nil, ErrNotFound},
		{"nil", []*net.SRV{nil}, nil, nil},
		{"port", []*net.SRV{fixtureSRV("a.test", 0)}, nil, nil},
		{"identity", []*net.SRV{fixtureSRV("192.0.2.1", 389)}, nil, nil},
		{"addresses", []*net.SRV{fixtureSRV("a.test", 389)}, make([]string, MaxAddresses+1), ErrCapacity},
		{"invalid-ip", []*net.SRV{fixtureSRV("a.test", 389)}, []string{"not-an-ip"}, ErrNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolver := &fixtureResolver{srv: func(context.Context, string) ([]*net.SRV, error) { return test.records, nil }}
			if test.host != nil {
				resolver.host = func(context.Context, string) ([]string, error) { return test.host, nil }
			}

			locator := fixtureLocator(t, Options{Resolver: resolver, MaxControllers: 1})
			if result, err := locator.Locate(t.Context(), Request{}); err == nil || (test.want != nil && !errors.Is(err, test.want)) || len(result.Candidates) != 0 {
				t.Fatalf("bad data produced success: %+v %v, want %v", result, err, test.want)
			}
		})
	}
	resolver := &fixtureResolver{srv: func(context.Context, string) ([]*net.SRV, error) { return nil, fmt.Errorf("must not be called") }}
	locator := fixtureLocator(t, Options{Resolver: resolverWithoutInvalidation{resolver}})
	if _, err := locator.Locate(t.Context(), Request{Refresh: true}); !errors.Is(err, ErrInvalidOptions) {
		t.Fatal("unsupported refresh silently ignored", err)
	}
	if _, err := locator.Locate(t.Context(), Request{Role: RoleLDAP | RoleKerberos}); !errors.Is(err, ErrInvalidOptions) {
		t.Fatal("invalid role accepted", err)
	}
}
