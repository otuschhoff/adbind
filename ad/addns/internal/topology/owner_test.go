package topology

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
)

func TestConstructorNoIOAndStrictOptions(t *testing.T) {
	w := newTestWorld(t)
	options := w.options()
	owner, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	if w.count() != 0 || w.active.Load() != 0 {
		t.Fatal("constructor performed wire work")
	}
	options.Bootstrap[0] = netip.MustParseAddrPort("192.0.2.201:53")
	if owner.options.Bootstrap[0] != testBootstrap {
		t.Fatal("constructor borrowed mutable bootstrap slice")
	}
	if err := owner.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Options){
		"missing-domain":        func(o *Options) { o.Domain = "" },
		"numeric-domain":        func(o *Options) { o.Domain = "192.0.2.1" },
		"missing-probe":         func(o *Options) { o.RecursionProbeZone = "" },
		"probe-is-domain":       func(o *Options) { o.RecursionProbeZone = testDomain },
		"probe-in-domain":       func(o *Options) { o.RecursionProbeZone = "probe." + testDomain },
		"invalid-site":          func(o *Options) { o.Site = "site.other" },
		"invalid-bootstrap":     func(o *Options) { o.Bootstrap = []netip.AddrPort{{}} },
		"unspecified-bootstrap": func(o *Options) { o.Bootstrap = []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:53")} },
		"multicast-bootstrap":   func(o *Options) { o.Bootstrap = []netip.AddrPort{netip.MustParseAddrPort("224.0.0.1:53")} },
		"bootstrap-port-zero":   func(o *Options) { o.Bootstrap = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:0")} },
		"explicit-data-server":  func(o *Options) { o.DNS.Servers = []netip.AddrPort{testBootstrap} },
		"negative-candidates":   func(o *Options) { o.MaxCandidates = -1 },
		"too-many-candidates":   func(o *Options) { o.MaxCandidates = 4097 },
		"address-limit":         func(o *Options) { o.MaxAddressesPerCandidate = 65 },
		"probe-limit":           func(o *Options) { o.ConcurrentProbes = 33 },
		"selected-limit":        func(o *Options) { o.DNS.MaxServers = 129 },
		"operation-limit":       func(o *Options) { o.DNS.MaxOperations = 1025 },
		"attempt-limit":         func(o *Options) { o.DNS.MaxAttempts = 129 },
		"total-address-limit":   func(o *Options) { o.DNS.MaxAddresses = 4097 },
		"spacing-negative":      func(o *Options) { o.MinSpacing = -time.Second },
		"spacing-over-cadence":  func(o *Options) { o.MinSpacing = 11 * time.Second },
		"cadence-over-stale":    func(o *Options) { o.Cadence = 2 * time.Minute },
		"stale-over-hour":       func(o *Options) { o.MaxStale = time.Hour + time.Nanosecond },
		"refresh-over-lookup":   func(o *Options) { o.RefreshTimeout = 5 * time.Second },
		"refresh-negative":      func(o *Options) { o.RefreshTimeout = -time.Second },
		"lookup-negative":       func(o *Options) { o.DNS.Timeout = -time.Second },
		"attempt-too-large":     func(o *Options) { o.DNS.AttemptTimeout = 11 * time.Second },
		"wire-record-limit":     func(o *Options) { o.DNS.MaxRecords = 8193 },
		"wire-byte-limit":       func(o *Options) { o.DNS.MaxMessageBytes = 65536 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			o := w.options()
			mutate(&o)
			owner, err := New(o)
			if owner != nil {
				_ = owner.Close(context.Background())
			}
			if !errors.Is(err, dns.ErrInvalidOptions) {
				t.Fatalf("New error=%v, want ErrInvalidOptions", err)
			}
		})
	}
	if w.count() != 0 {
		t.Fatal("invalid constructor attempted I/O")
	}
}

func TestConstructorProvidedBudgetMustRespectAttemptLimit(t *testing.T) {
	for _, shared := range []bool{false, true} {
		for _, capacity := range []int{0, 1, 2, 3} {
			t.Run(fmt.Sprintf("shared=%v/capacity=%d/declared=2", shared, capacity), func(t *testing.T) {
				w := newTestWorld(t)
				options := w.options()
				options.DNS.MaxAttempts = 2
				if shared {
					options.Budget = dnswire.NewSharedBudget(capacity)
				} else {
					options.Budget = dnswire.NewBudget(capacity)
				}
				owner, err := New(options)
				if owner != nil {
					if closeErr := owner.Close(context.Background()); closeErr != nil {
						t.Fatalf("Close constructed owner: %v", closeErr)
					}
				}
				if capacity == 0 || capacity > options.DNS.MaxAttempts {
					if !errors.Is(err, dns.ErrInvalidOptions) {
						t.Fatalf("provided budget capacity=%d exceeds valid range 1..%d: New error=%v, want ErrInvalidOptions",
							capacity, options.DNS.MaxAttempts, err)
					}
				} else if err != nil || owner == nil {
					t.Fatalf("valid smaller/equal provided budget rejected: capacity=%d err=%v", capacity, err)
				}
				if w.count() != 0 || w.active.Load() != 0 {
					t.Fatal("provided-budget constructor performed I/O")
				}
			})
		}
	}
}

func TestNamespaceSOAAndCoownerCNAMECannotQualify(t *testing.T) {
	for _, mode := range []string{"namespace-coowner", "namespace-coowner-first"} {
		t.Run(mode, func(t *testing.T) {
			w := newTestWorld(t)
			w.proof[netip.MustParseAddrPort("192.0.2.1:53")] = mode
			owner := testOwner(t, w, nil)
			plan, err := owner.Ensure(context.Background())
			if !errors.Is(err, dns.ErrUnavailable) || !errors.Is(err, dns.ErrInconsistent) || len(plan.Servers) != 0 {
				t.Errorf("namespace SOA plus co-owner IN CNAME qualified: plan=%+v err=%v; want empty unavailable plan with ErrInconsistent", plan, err)
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			for _, request := range w.requests {
				if request.server != testBootstrap && strings.HasSuffix(request.name, "."+testProbeZone) {
					t.Errorf("contradictory namespace proof progressed to external recursion probe: %+v", request)
				}
			}
		})
	}
}

func TestQualificationProofAndFreshLabels(t *testing.T) {
	for _, mode := range []string{"", "positive", "nxdomain", "non-dns", "aa", "no-ra", "irrelevant", "bare", "alias", "servfail", "unusable", "multicast", "coowner", "nxdomain-positive"} {
		t.Run(mode, func(t *testing.T) {
			w := newTestWorld(t)
			address := netip.MustParseAddrPort("192.0.2.1:53")
			w.proof[address] = mode
			owner := testOwner(t, w, nil)
			plan, err := owner.Ensure(context.Background())
			accepted := mode == "" || mode == "positive" || mode == "nxdomain"
			if accepted {
				if err != nil || len(plan.Servers) != 1 {
					t.Fatalf("usable %s proof rejected: plan=%+v err=%v", mode, plan, err)
				}
			} else if !errors.Is(err, dns.ErrUnavailable) || len(plan.Servers) != 0 {
				t.Fatalf("unqualified %s proof admitted: plan=%+v err=%v", mode, plan, err)
			}
			switch mode {
			case "unusable", "multicast", "irrelevant", "bare", "alias":
				if !errors.Is(err, dns.ErrMalformed) {
					t.Fatalf("malformed %s proof lost typed cause: %v", mode, err)
				}
			case "coowner", "nxdomain-positive":
				if !errors.Is(err, dns.ErrInconsistent) {
					t.Fatalf("inconsistent %s proof lost typed cause: %v", mode, err)
				}
			}
			w.advance(time.Second)
			_, _ = owner.Refresh(context.Background())
			w.mu.Lock()
			defer w.mu.Unlock()
			seen := make(map[string]bool)
			for _, q := range w.requests {
				if q.server != address || !strings.HasSuffix(q.name, "."+testProbeZone) {
					continue
				}
				if seen[q.name] {
					t.Fatalf("recursion label reused: %s", q.name)
				}
				seen[q.name] = true
			}
			if mode != "non-dns" && len(seen) != 2 {
				t.Fatalf("fresh proof requests=%v, want two", seen)
			}
		})
	}
}

func TestNSAndBorrowedLocatorAdapterAreCacheFree(t *testing.T) {
	w := newTestWorld(t)
	w.ns = []string{"ns.outside.example"}
	w.dc = []string{"dc.ad.example", "ldap-only.ad.example"}
	w.addresses = map[string][]netip.Addr{
		"ns.outside.example":   {netip.MustParseAddr("192.0.2.10")},
		"dc.ad.example":        {netip.MustParseAddr("192.0.2.11")},
		"ldap-only.ad.example": {netip.MustParseAddr("192.0.2.12")},
	}
	w.proof[netip.MustParseAddrPort("192.0.2.12:53")] = "non-dns"
	owner := testOwner(t, w, nil)
	first := testEnsure(t, owner)
	if len(first.Servers) != 2 || owner.Snapshot().Unverified != 1 {
		t.Fatalf("NS/non-DNS DC qualification: %+v", owner.Snapshot())
	}
	w.mu.Lock()
	for _, q := range w.requests {
		if q.server.Addr() == netip.MustParseAddr("203.0.113.99") {
			t.Fatal("trusted out-of-bailiwick additional glue")
		}
	}
	w.mu.Unlock()
	w.advance(time.Second)
	_, _ = owner.Refresh(context.Background())
	w.mu.Lock()
	defer w.mu.Unlock()
	counts := make(map[testQuestion]int)
	for _, q := range w.requests {
		counts[q]++
	}
	for _, q := range []testQuestion{
		{testBootstrap, testDomain, dnsmessage.TypeNS},
		{testBootstrap, srvName(testDomain, ""), dnsmessage.TypeSRV},
		{testBootstrap, "ns.outside.example", dnsmessage.TypeA},
		{testBootstrap, "ns.outside.example", dnsmessage.TypeAAAA},
		{testBootstrap, "dc.ad.example", dnsmessage.TypeA},
		{testBootstrap, "dc.ad.example", dnsmessage.TypeAAAA},
	} {
		if counts[q] != 2 {
			t.Errorf("borrowed cache-free control question %+v sent %d times, want 2", q, counts[q])
		}
	}
}

func TestOnDemandCadenceExplicitRefreshAndZeroTTLSpacing(t *testing.T) {
	for _, ttl := range []uint32{3600, 0, 2} {
		t.Run(fmt.Sprint(ttl), func(t *testing.T) {
			w := newTestWorld(t)
			w.ttl = ttl
			owner := testOwner(t, w, nil)
			testEnsure(t, owner)
			initial := w.count()
			for range 20 {
				testEnsure(t, owner)
				if _, err := owner.Refresh(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			if w.count() != initial {
				t.Fatal("busy calls ignored minimum spacing")
			}
			expectedDue := 10 * time.Second
			switch ttl {
			case 0:
				expectedDue = time.Second
			case 2:
				expectedDue = 2 * time.Second
			}
			if due := owner.Snapshot().NextRefresh.Sub(w.clock()); due != expectedDue {
				t.Fatalf("due=%v want %v", due, expectedDue)
			}
			w.advance(expectedDue - time.Nanosecond)
			testEnsure(t, owner)
			if w.count() != initial {
				t.Fatal("on-demand refresh before due")
			}
			w.advance(time.Nanosecond)
			testEnsure(t, owner)
			if w.count() != 2*initial {
				t.Fatalf("due refresh wire count=%d want %d", w.count(), 2*initial)
			}
			w.advance(time.Second)
			_, err := owner.Refresh(context.Background())
			if err != nil || w.count() != 3*initial {
				t.Fatalf("explicit Refresh not performed: count=%d err=%v", w.count(), err)
			}
			before := w.count()
			time.Sleep(5 * time.Millisecond)
			if w.count() != before {
				t.Fatal("background idle refresh")
			}
		})
	}
}

func TestFailedRefreshRetryRetainsCapabilityOnlyUntilStaleExpiry(t *testing.T) {
	w := newTestWorld(t)
	owner := testOwner(t, w, nil)
	first := testEnsure(t, owner)
	initialSuccess := owner.Snapshot().LastSuccess
	w.advance(10 * time.Second)
	w.mu.Lock()
	w.bad[testDomain] = dnsmessage.RCodeServerFailure
	w.bad[srvName(testDomain, "")] = dnsmessage.RCodeServerFailure
	w.proof[first.Servers[0].Address] = "servfail"
	w.mu.Unlock()
	plan := testEnsure(t, owner)
	snapshot := owner.Snapshot()
	if len(plan.Issues) == 0 || snapshot.LastError == nil || snapshot.LastSuccess != initialSuccess {
		t.Fatalf("failed refresh missing stale evidence: %+v", snapshot)
	}
	if plan.Servers[0] != first.Servers[0] {
		t.Fatalf("failed refresh extended successful timestamps: before=%+v after=%+v", first.Servers[0], plan.Servers[0])
	}
	if snapshot.NextRetry != w.clock().Add(time.Second) || snapshot.NextRefresh != snapshot.NextRetry {
		t.Fatalf("retry floor: %+v", snapshot)
	}
	count := w.count()
	for range 10 {
		testEnsure(t, owner)
		_, _ = owner.Refresh(context.Background())
	}
	if w.count() != count {
		t.Fatal("failure retry storm")
	}
	w.advance(time.Minute - 10*time.Second)
	if err := owner.Validate(first); !errors.Is(err, dns.ErrTopologyChanged) {
		t.Fatalf("expired retained token validated: %v", err)
	}
	if plan, err := owner.Ensure(context.Background()); !errors.Is(err, dns.ErrUnavailable) || len(plan.Servers) != 0 {
		t.Fatalf("stale endpoint admitted at boundary: %+v %v", plan, err)
	}
}

func TestAcceptedMembershipAndAddressWithdrawalsSurviveFailedProbes(t *testing.T) {
	for _, membership := range []bool{true, false} {
		t.Run(fmt.Sprintf("membership=%v", membership), func(t *testing.T) {
			w := newTestWorld(t)
			owner := testOwner(t, w, nil)
			old := testEnsure(t, owner)
			w.advance(time.Second)
			w.mu.Lock()
			newAddress := netip.MustParseAddr("192.0.2.2")
			if membership {
				w.ns = []string{"replacement.ad.example"}
				w.addresses["replacement.ad.example"] = []netip.Addr{newAddress}
			} else {
				w.addresses["ns.ad.example"] = []netip.Addr{newAddress}
			}
			w.proof[netip.AddrPortFrom(newAddress, 53)] = "non-dns"
			w.mu.Unlock()
			result, err := owner.Refresh(context.Background())
			if !errors.Is(err, dns.ErrUnavailable) || !result.MembershipComplete || len(result.Servers) != 0 {
				t.Fatalf("withdrawals not published despite replacement failure: %+v %v", result, err)
			}
			if err := owner.Validate(old); !errors.Is(err, dns.ErrTopologyChanged) {
				t.Fatalf("removed plan accepted: %v", err)
			}
			if plan, err := owner.Ensure(context.Background()); !errors.Is(err, dns.ErrUnavailable) || len(plan.Servers) != 0 {
				t.Fatalf("old snapshot resurrected: %+v %v", plan, err)
			}
		})
	}
}

func TestInterruptedSourceAndAddressRetentionDoNotExtendCapability(t *testing.T) {
	for _, failure := range []string{"ns", "dc", "address"} {
		t.Run(failure, func(t *testing.T) {
			w := newTestWorld(t)
			w.dc = []string{"dc.ad.example"}
			w.addresses["dc.ad.example"] = []netip.Addr{netip.MustParseAddr("192.0.2.2")}
			owner := testOwner(t, w, nil)
			before := testEnsure(t, owner)
			w.advance(10 * time.Second)
			w.mu.Lock()
			for _, server := range before.Servers {
				w.proof[server.Address] = "servfail"
			}
			switch failure {
			case "ns":
				w.bad[testDomain] = dnsmessage.RCodeServerFailure
				w.dc = nil
			case "dc":
				w.ns = nil
				w.bad[srvName(testDomain, "")] = dnsmessage.RCodeServerFailure
			case "address":
				w.bad["ns.ad.example"] = dnsmessage.RCodeServerFailure
				w.bad["dc.ad.example"] = dnsmessage.RCodeServerFailure
			}
			w.mu.Unlock()
			after := testEnsure(t, owner)
			if len(after.Servers) != 2 || len(after.Issues) == 0 {
				t.Fatalf("interrupted discovery established withdrawal: %+v", owner.Snapshot())
			}
			for i, server := range after.Servers {
				previous := before.Servers[i]
				if server.QualifiedAt != previous.QualifiedAt || server.Expires != previous.Expires {
					t.Fatalf("failure extended capability: before=%+v after=%+v", previous, server)
				}
				if failure == "address" && server.AddressAt != previous.AddressAt {
					t.Fatal("failed address resolution refreshed address timestamp")
				}
				if failure != "address" && server.MembershipAt != previous.MembershipAt {
					t.Fatal("incomplete membership refreshed membership timestamp")
				}
			}
		})
	}
}

func TestCopiedPlansAndRetainedTokenValidation(t *testing.T) {
	w := newTestWorld(t)
	owner := testOwner(t, w, nil)
	old := testEnsure(t, owner)
	copied := testEnsure(t, owner)
	copied.Servers[0].Token++
	copied.Servers[0].Address = testBootstrap
	snapshot := owner.Snapshot()
	snapshot.Servers[0].Token++
	snapshot.Servers[0].Address = testBootstrap
	if !reflect.DeepEqual(old.Servers, owner.Snapshot().Servers) {
		t.Fatal("caller mutation leaked into owner")
	}
	w.advance(time.Second)
	w.mu.Lock()
	w.ns = append(w.ns, "added.ad.example")
	w.addresses["added.ad.example"] = []netip.Addr{netip.MustParseAddr("192.0.2.2")}
	w.mu.Unlock()
	if _, err := owner.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if owner.Snapshot().Generation == old.Generation {
		t.Fatal("addition did not update generation")
	}
	if err := owner.Validate(old); err != nil {
		t.Fatalf("unrelated addition invalidated retained token: %v", err)
	}
	w.advance(time.Second)
	w.mu.Lock()
	w.ns = []string{"added.ad.example"}
	w.mu.Unlock()
	if _, err := owner.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := owner.Validate(old); !errors.Is(err, dns.ErrTopologyChanged) {
		t.Fatalf("removed token accepted: %v", err)
	}
	w.advance(time.Second)
	w.mu.Lock()
	w.ns = append(w.ns, "ns.ad.example")
	w.mu.Unlock()
	if _, err := owner.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := owner.Validate(old); !errors.Is(err, dns.ErrTopologyChanged) {
		t.Fatalf("reintroduction revived retired token: %v", err)
	}
	current := testEnsure(t, owner)
	w.advance(time.Minute)
	if err := owner.Validate(current); !errors.Is(err, dns.ErrTopologyChanged) {
		t.Fatalf("expired current plan validated: %v", err)
	}
	if err := owner.Validate(Plan{}); !errors.Is(err, dns.ErrUnavailable) {
		t.Fatalf("empty plan validated: %v", err)
	}
}

func TestSelectedLimitRotatesUnverifiedWithoutTruncatingMembership(t *testing.T) {
	w := newTestWorld(t)
	w.ns = nil
	for i := 1; i <= 5; i++ {
		host := fmt.Sprintf("ns%d.ad.example", i)
		w.ns = append(w.ns, host)
		w.addresses[host] = []netip.Addr{netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i))}
	}
	owner := testOwner(t, w, func(o *Options) { o.DNS.MaxServers = 2 })
	testEnsure(t, owner)
	if s := owner.Snapshot(); !s.MembershipComplete || s.Candidates != 5 || s.Unverified != 3 || s.LastProbes != 2 {
		t.Fatalf("selected limit incorrectly truncated discovery: %+v", s)
	}
	for range 6 {
		w.advance(time.Second)
		testEnsure(t, owner)
		result, err := owner.Refresh(context.Background())
		if err != nil || len(result.Servers) > 2 || result.LastProbes > 2 {
			t.Fatalf("bounded rotation: %+v err=%v", result, err)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	probed := make(map[netip.AddrPort]bool)
	for _, q := range w.requests {
		if q.kind == dnsmessage.TypeSOA && q.server != testBootstrap {
			probed[q.server] = true
		}
	}
	if len(probed) != 5 {
		t.Fatalf("unverified rotation starved candidates: %v", probed)
	}
}

func TestRawCandidateAndAddressCapacityRejectRatherThanSlice(t *testing.T) {
	for _, kind := range []string{"ns", "dc", "union", "per-host", "total", "duplicate-ns"} {
		t.Run(kind, func(t *testing.T) {
			w := newTestWorld(t)
			owner := testOwner(t, w, func(o *Options) {
				o.MaxCandidates = 2
				o.MaxAddressesPerCandidate = 2
				o.DNS.MaxAddresses = 2
				o.DNS.MaxServers = 1
			})
			old := testEnsure(t, owner)
			w.advance(time.Second)
			w.mu.Lock()
			switch kind {
			case "ns":
				w.ns = []string{"ns.ad.example", "a.ad.example", "b.ad.example"}
			case "duplicate-ns":
				w.ns = []string{"ns.ad.example", "ns.ad.example", "ns.ad.example"}
			case "dc":
				w.dc = []string{"a.ad.example", "b.ad.example", "c.ad.example"}
			case "union":
				w.dc = []string{"a.ad.example", "b.ad.example"}
			case "per-host":
				w.addresses["ns.ad.example"] = []netip.Addr{
					netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3"),
				}
			case "total":
				w.ns = append(w.ns, "a.ad.example")
				w.addresses["a.ad.example"] = []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")}
			}
			w.mu.Unlock()
			result, err := owner.Refresh(context.Background())
			if !errors.Is(err, dns.ErrCapacity) {
				t.Fatalf("oversized %s evidence not rejected: result=%+v err=%v", kind, result, err)
			}
			if err := owner.Validate(old); err != nil {
				t.Fatalf("rejected incomplete oversized evidence withdrew existing endpoint: %v", err)
			}
		})
	}
}

func TestSharedRefreshBoundedWaitersAndOneCancellation(t *testing.T) {
	w := newTestWorld(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	w.hook = func(ctx context.Context, q testQuestion) error {
		if q.server == testBootstrap && q.kind == dnsmessage.TypeNS {
			once.Do(func() { close(entered) })
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	owner := testOwner(t, w, func(o *Options) { o.DNS.MaxOperations = 2 })
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	second := make(chan error, 1)
	go func() { _, err := owner.Ensure(ctx); first <- err }()
	testWait(t, entered, "shared producer")
	go func() { _, err := owner.Ensure(context.Background()); second <- err }()
	testEventually(t, func() bool {
		_, waiters := owner.calls.Snapshot()
		return owner.Snapshot().ActiveOperations == 2 && waiters == 2
	}, "two admitted and joined waiters")
	if _, err := owner.Ensure(context.Background()); !errors.Is(err, dns.ErrCapacity) {
		t.Fatalf("excess Ensure waiter accepted: %v", err)
	}
	if _, err := owner.Refresh(context.Background()); !errors.Is(err, dns.ErrCapacity) {
		t.Fatalf("excess Refresh waiter accepted: %v", err)
	}
	if w.count() != 1 {
		t.Fatalf("joined waiters multiplied producers: requests=%d", w.count())
	}
	cancel()
	select {
	case err := <-first:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("first cancellation lost: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled waiter did not return")
	}
	if w.count() != 1 {
		t.Fatal("one canceled waiter restarted producer")
	}
	close(release)
	select {
	case err := <-second:
		if err != nil {
			t.Fatalf("one waiter cancellation killed shared producer: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("remaining waiter did not finish")
	}
	if w.count() != 6 {
		t.Fatalf("one shared refresh sent %d requests, want NS+SRV+A+AAAA+SOA+probe = 6", w.count())
	}
	testEventually(t, func() bool { return owner.Snapshot().ActiveOperations == 0 && owner.Snapshot().ActiveAttempts == 0 }, "owner drain")
}

func TestOneAdmittedRefreshAllowsNestedMultiControllerControlWork(t *testing.T) {
	w := newTestWorld(t)
	w.ns = nil
	w.dc = []string{"a.ad.example", "b.ad.example", "c.ad.example"}
	for i, host := range w.dc {
		w.addresses[host] = []netip.Addr{netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1))}
	}
	firstAddress, releaseAddress := make(chan struct{}), make(chan struct{})
	var enteredOnce, releaseOnce sync.Once
	w.hook = func(ctx context.Context, q testQuestion) error {
		if q.server == testBootstrap && (q.kind == dnsmessage.TypeA || q.kind == dnsmessage.TypeAAAA) {
			enteredOnce.Do(func() { close(firstAddress) })
			select {
			case <-releaseAddress:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	owner := testOwner(t, w, func(o *Options) {
		o.DNS.MaxOperations = 1
		o.DNS.MaxAttempts = 1
	})
	release := func() { releaseOnce.Do(func() { close(releaseAddress) }) }
	t.Cleanup(release)
	type outcome struct {
		result Result
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := owner.Refresh(context.Background())
		done <- outcome{result, err}
	}()
	testWait(t, firstAddress, "nested controller address lookup")
	// Do not release the first wire request before the other host workers
	// have either joined bounded control work or recorded admission failures.
	testEventually(t, func() bool {
		owner.resolver.mu.Lock()
		completed := len(owner.resolver.addresses)
		owner.resolver.mu.Unlock()
		return completed >= 2 || owner.control.Snapshot().ActiveOperations >= 3
	}, "all three nested controller workers reaching control admission")
	if snapshot := owner.Snapshot(); snapshot.ActiveOperations != 1 || snapshot.ActiveAttempts != 1 {
		t.Fatalf("one admitted refresh accounting: %+v", snapshot)
	}
	if _, err := owner.Ensure(context.Background()); !errors.Is(err, dns.ErrCapacity) {
		t.Fatalf("second public operation bypassed outer admission limit: %v", err)
	}
	release()
	select {
	case completed := <-done:
		if completed.err != nil || completed.result.LastError != nil ||
			!completed.result.MembershipComplete || completed.result.Candidates != 3 ||
			completed.result.Qualified != 3 || completed.result.Unverified != 0 {
			t.Fatalf("nested multi-host control work charged public-operation slots: result=%+v err=%v; want complete three-controller refresh under one outer operation", completed.result, completed.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serialized nested controller refresh did not finish")
	}
	if w.peak.Load() > 1 {
		t.Fatalf("nested control/probe work exceeded serialized attempt budget: peak=%d", w.peak.Load())
	}
}

func TestLastWaiterCancellationDrainsBeforeRestart(t *testing.T) {
	w := newTestWorld(t)
	entered, canceled, drain := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	w.hook = func(ctx context.Context, q testQuestion) error {
		if q.kind == dnsmessage.TypeNS {
			once.Do(func() { close(entered) })
			<-ctx.Done()
			onceCanceled := func() {
				select {
				case <-canceled:
				default:
					close(canceled)
				}
			}
			onceCanceled()
			<-drain
			return ctx.Err()
		}
		return nil
	}
	owner := testOwner(t, w, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := owner.Ensure(ctx); done <- err }()
	testWait(t, entered, "last waiter producer")
	cancel()
	testWait(t, canceled, "producer cancellation")
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("last waiter did not detach")
	}
	close(drain)
	testEventually(t, func() bool { return owner.Snapshot().ActiveAttempts == 0 }, "canceled sockets")
	w.mu.Lock()
	w.hook = nil
	w.mu.Unlock()
	w.advance(time.Second)
	testEnsure(t, owner)
}

func TestControlAndProbesShareAttemptBudget(t *testing.T) {
	w := newTestWorld(t)
	w.ns = []string{"a.ad.example", "b.ad.example", "c.ad.example", "d.ad.example"}
	for i, host := range w.ns {
		w.addresses[host] = []netip.Addr{netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1))}
	}
	budget := dnswire.NewBudget(2)
	owner := testOwner(t, w, func(o *Options) {
		o.Budget = budget
		o.DNS.MaxAttempts = 2
		o.ConcurrentProbes = 4
	})
	entered, release := make(chan struct{}, 8), make(chan struct{})
	w.hook = func(ctx context.Context, q testQuestion) error {
		if q.server != testBootstrap && q.kind == dnsmessage.TypeSOA {
			entered <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	done := make(chan error, 1)
	go func() { _, err := owner.Ensure(context.Background()); done <- err }()
	testWait(t, entered, "first probe")
	testWait(t, entered, "second probe")
	if budget.Active() != 2 || owner.Snapshot().ActiveAttempts != 2 {
		t.Fatalf("probes not using shared attempt owner: budget=%d snapshot=%+v", budget.Active(), owner.Snapshot())
	}
	select {
	case <-entered:
		t.Fatal("third probe exceeded two shared slots")
	default:
	}
	releaseBudget, err := budget.Acquire(func() context.Context {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}())
	if releaseBudget != nil {
		releaseBudget()
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled shared admission error=%v", err)
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bounded probes did not drain")
	}
	testEventually(t, func() bool { return budget.Active() == 0 }, "shared budget release")
	if w.peak.Load() > 2 {
		t.Fatalf("control/probe connections exceeded shared attempts: peak=%d", w.peak.Load())
	}
}

func TestIncompleteCloseCanBeRetriedAndBorrowedDialerSurvives(t *testing.T) {
	w := newTestWorld(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	owner := testOwner(t, w, func(o *Options) {
		original := o.DNS.DialContext
		o.DNS.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			once.Do(func() { close(entered) })
			<-ctx.Done()
			<-release
			return original(ctx, network, address)
		}
	})
	done := make(chan error, 1)
	go func() { _, err := owner.Ensure(context.Background()); done <- err }()
	testWait(t, entered, "borrowed dialer")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := owner.Close(ctx)
	if !errors.Is(err, dns.ErrCleanupIncomplete) || !errors.Is(err, context.Canceled) {
		t.Fatalf("incomplete close lost sentinels: %v", err)
	}
	if _, err := owner.Ensure(context.Background()); !errors.Is(err, dns.ErrClosed) {
		t.Fatalf("closed owner admitted Ensure: %v", err)
	}
	if _, err := owner.Refresh(context.Background()); !errors.Is(err, dns.ErrClosed) {
		t.Fatalf("closed owner admitted Refresh: %v", err)
	}
	if err := owner.Validate(Plan{}); !errors.Is(err, dns.ErrClosed) {
		t.Fatalf("closed owner Validate: %v", err)
	}
	close(release)
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, dns.ErrClosed) {
			t.Fatalf("operation canceled by Close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close cancellation did not release operation")
	}
	if err := owner.Close(context.Background()); err != nil {
		t.Fatalf("retry Close: %v", err)
	}
	other := testOwner(t, w, nil)
	testEnsure(t, other)
	if snapshot := owner.Snapshot(); !snapshot.Closed || snapshot.ActiveAttempts != 0 || snapshot.ActiveOperations != 0 {
		t.Fatalf("Close did not drain: %+v", snapshot)
	}
}
