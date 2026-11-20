package topology

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
)

func TestEndpointFailureDemandIsTokenGuardedAndSpacingBounded(t *testing.T) {
	w := newTestWorld(t)
	owner := testOwner(t, w, nil)
	old := testEnsure(t, owner)
	initial := w.count()
	if err := owner.RequestRefresh(old.Servers[0]); err != nil {
		t.Fatal(err)
	}
	testEnsure(t, owner)
	if w.count() != initial {
		t.Fatal("endpoint failure demand bypassed minimum spacing")
	}
	w.advance(time.Second)
	testEnsure(t, owner)
	if w.count() != initial*2 {
		t.Fatal("endpoint failure demand did not cause next permitted refresh")
	}
	w.advance(time.Second)
	w.mu.Lock()
	w.ns = []string{"other.ad.example"}
	w.addresses["other.ad.example"] = []netip.Addr{netip.MustParseAddr("192.0.2.2")}
	w.mu.Unlock()
	if _, err := owner.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	next := owner.Snapshot().NextRefresh
	if err := owner.RequestRefresh(old.Servers[0]); !errors.Is(err, dns.ErrTopologyChanged) {
		t.Fatalf("retired failure token accepted: %v", err)
	}
	if owner.Snapshot().NextRefresh != next {
		t.Fatal("retired failure token changed refresh demand")
	}
	w.advance(time.Second)
	w.mu.Lock()
	w.ns = append(w.ns, "ns.ad.example")
	w.mu.Unlock()
	if _, err := owner.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	next = owner.Snapshot().NextRefresh
	if err := owner.RequestRefresh(old.Servers[0]); !errors.Is(err, dns.ErrTopologyChanged) {
		t.Fatalf("old token revived on same-address reintroduction: %v", err)
	}
	if owner.Snapshot().NextRefresh != next {
		t.Fatal("reintroduced stale failure token changed refresh demand")
	}
	current := testEnsure(t, owner)
	w.advance(time.Minute)
	if err := owner.RequestRefresh(current.Servers[0]); !errors.Is(err, dns.ErrTopologyChanged) {
		t.Fatalf("expired failure token accepted: %v", err)
	}
	if err := owner.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := owner.RequestRefresh(current.Servers[0]); !errors.Is(err, dns.ErrClosed) {
		t.Fatalf("closed failure demand: %v", err)
	}
}

func TestCompleteNegativeMembershipAndAddressEvidenceWithdraws(t *testing.T) {
	for _, absence := range []string{"membership", "address"} {
		t.Run(absence, func(t *testing.T) {
			w := newTestWorld(t)
			owner := testOwner(t, w, nil)
			old := testEnsure(t, owner)
			w.advance(time.Second)
			w.mu.Lock()
			if absence == "membership" {
				w.ns = nil
				w.dc = nil
			} else {
				w.addresses["ns.ad.example"] = nil
			}
			w.mu.Unlock()
			result, err := owner.Refresh(context.Background())
			if !errors.Is(err, dns.ErrUnavailable) || !result.MembershipComplete || len(result.Servers) != 0 {
				t.Fatalf("complete SOA-backed %s absence retained endpoint: %+v err=%v", absence, result, err)
			}
			if err := owner.Validate(old); !errors.Is(err, dns.ErrTopologyChanged) {
				t.Fatalf("withdrawn token accepted: %v", err)
			}
		})
	}
}

func TestSiteThenDNSSourcePriorityAndIndependentSiteEvidence(t *testing.T) {
	w := newTestWorld(t)
	w.ns = []string{"ns.ad.example"}
	w.dc = []string{"dc.ad.example", "local.ad.example"}
	w.siteDC = []string{"local.ad.example"}
	w.addresses["dc.ad.example"] = []netip.Addr{netip.MustParseAddr("192.0.2.2")}
	w.addresses["local.ad.example"] = []netip.Addr{netip.MustParseAddr("192.0.2.3")}
	owner := testOwner(t, w, func(o *Options) { o.Site = "branch"; o.DNS.MaxServers = 2 })
	plan := testEnsure(t, owner)
	if len(plan.Servers) != 2 || plan.Servers[0].Address.Addr() != netip.MustParseAddr("192.0.2.3") ||
		plan.Servers[1].Address.Addr() != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("site then NS preferred selection: %+v", plan)
	}
	w.advance(time.Second)
	_, _ = owner.Refresh(context.Background())
	plan = testEnsure(t, owner)
	if plan.Servers[0].Address.Addr() != netip.MustParseAddr("192.0.2.3") ||
		plan.Servers[1].Address.Addr() != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("rotation displaced eligible site/NS preferred plan: %+v", plan)
	}
	w.advance(time.Second)
	w.mu.Lock()
	w.dc = nil
	w.siteDC = []string{"local.ad.example"}
	w.mu.Unlock()
	result, err := owner.Refresh(context.Background())
	if err != nil || !result.MembershipComplete {
		t.Fatalf("independent site evidence after domain absence: %+v %v", result, err)
	}
	if err := owner.Validate(Plan{Servers: []Server{plan.Servers[0]}}); err != nil {
		t.Fatalf("site member withdrawn after complete domain absence: %v", err)
	}
}

func TestInterruptedSiteEvidenceCannotWithdrawDomainMembers(t *testing.T) {
	w := newTestWorld(t)
	w.dc = []string{"dc.ad.example"}
	w.siteDC = []string{"local.ad.example"}
	w.addresses["dc.ad.example"] = []netip.Addr{netip.MustParseAddr("192.0.2.2")}
	w.addresses["local.ad.example"] = []netip.Addr{netip.MustParseAddr("192.0.2.3")}
	owner := testOwner(t, w, func(o *Options) { o.Site = "branch" })
	old := testEnsure(t, owner)
	w.advance(time.Second)
	w.mu.Lock()
	w.dc = nil
	w.ns = nil
	w.bad[srvName(testDomain, "branch")] = dnsmessage.RCodeServerFailure
	for _, server := range old.Servers {
		w.proof[server.Address] = "servfail"
	}
	w.mu.Unlock()
	_, _ = owner.Refresh(context.Background())
	current := testEnsure(t, owner)
	if owner.Snapshot().MembershipComplete || len(current.Servers) != len(old.Servers) {
		t.Fatalf("mixed site failure established withdrawal: %+v", owner.Snapshot())
	}
	if err := owner.Validate(old); err != nil {
		t.Fatalf("mixed site failure retired old endpoint: %v", err)
	}
}

func TestInvalidGeneratedProbeLabelFailsWithoutExternalQuery(t *testing.T) {
	for _, label := range []string{"", "two.labels", "-label", "abcdefghijklmnopqrstuvwxyz"} {
		t.Run(label, func(t *testing.T) {
			w := newTestWorld(t)
			owner := testOwner(t, w, func(o *Options) {
				o.Label = func() (string, error) { return label, nil }
			})
			plan, err := owner.Ensure(context.Background())
			if !errors.Is(err, dns.ErrUnavailable) || !errors.Is(err, dns.ErrInvalidOptions) || len(plan.Servers) != 0 {
				t.Fatalf("invalid label error chain: plan=%+v err=%v", plan, err)
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			for _, request := range w.requests {
				if request.server != testBootstrap && request.kind == dnsmessage.TypeA {
					t.Fatalf("invalid generated label sent: %+v", request)
				}
			}
		})
	}
}

func TestCopiedIssueSlicesCannotMutateOwner(t *testing.T) {
	w := newTestWorld(t)
	owner := testOwner(t, w, nil)
	first := testEnsure(t, owner)
	w.advance(time.Second)
	w.mu.Lock()
	w.proof[first.Servers[0].Address] = "servfail"
	w.mu.Unlock()
	_, _ = owner.Refresh(context.Background())
	plan := testEnsure(t, owner)
	snapshot := owner.Snapshot()
	if len(plan.Issues) == 0 || len(snapshot.Issues) == 0 {
		t.Fatal("fixture failed to create explicit retained-endpoint issue")
	}
	original := snapshot.Issues[0]
	plan.Issues[0] = Issue{Stage: "caller-mutation"}
	snapshot.Issues[0] = Issue{Stage: "other-mutation"}
	if current := owner.Snapshot().Issues[0]; current.Stage != original.Stage || !errors.Is(current.Cause, original.Cause) {
		t.Fatalf("caller-owned issue mutation leaked: %+v", current)
	}
}

func TestReservedControlAdmissionProgressesWithOccupiedDataSlot(t *testing.T) {
	w := newTestWorld(t)
	budget := dnswire.NewSharedBudget(2)
	releaseData, err := budget.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer releaseData()
	owner := testOwner(t, w, func(o *Options) { o.Budget = budget; o.DNS.MaxAttempts = 2 })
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
	done := make(chan error, 1)
	go func() { _, err := owner.Ensure(context.Background()); done <- err }()
	testWait(t, entered, "reserved control work with data occupancy")
	if owner.Snapshot().ActiveAttempts != 2 || w.active.Load() != 1 {
		t.Fatalf("shared control/data accounting: %+v sockets=%d", owner.Snapshot(), w.active.Load())
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("control/probes starved behind occupied data slot: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reserved control refresh did not finish")
	}
	if budget.Active() != 1 {
		t.Fatalf("refresh leaked attempts: active=%d want borrowed data slot only", budget.Active())
	}
}

func TestCanceledProducerDrainPreventsOverlappingRestart(t *testing.T) {
	w := newTestWorld(t)
	entered, canceled, drain := make(chan struct{}), make(chan struct{}), make(chan struct{})
	owner := testOwner(t, w, func(o *Options) {
		original := o.DNS.DialContext
		var once sync.Once
		o.DNS.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			blocked := false
			once.Do(func() { blocked = true })
			if blocked {
				close(entered)
				<-ctx.Done()
				close(canceled)
				<-drain
				return nil, ctx.Err()
			}
			return original(ctx, network, address)
		}
	})
	var releaseOnce sync.Once
	releaseDrain := func() { releaseOnce.Do(func() { close(drain) }) }
	t.Cleanup(releaseDrain)
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := owner.Ensure(ctx); first <- err }()
	testWait(t, entered, "blocked borrowed producer")
	cancel()
	testWait(t, canceled, "last waiter canceled producer")
	select {
	case err := <-first:
		t.Fatalf("last waiter returned before canceled producer drained: %v", err)
	default:
	}
	second := make(chan error, 1)
	go func() { _, err := owner.Ensure(context.Background()); second <- err }()
	testEventually(t, func() bool { return owner.Snapshot().ActiveOperations == 2 }, "replacement waiter admission during drain")
	if w.count() != 0 || owner.Snapshot().ActiveAttempts != 1 {
		t.Fatalf("replacement producer overlapped canceled undrained producer: %+v wire=%d", owner.Snapshot(), w.count())
	}
	w.advance(time.Second)
	releaseDrain()
	select {
	case err := <-first:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("last waiter cancellation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("last waiter failed to return after drain")
	}
	select {
	case err := <-second:
		// A drained failed attempt may impose the retry floor before a replacement.
		if err != nil && !errors.Is(err, dns.ErrUnavailable) {
			t.Fatalf("replacement after drain: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("replacement waiter failed to finish after drain")
	}
	w.advance(time.Second)
	testEnsure(t, owner)
	testEventually(t, func() bool { return owner.Snapshot().ActiveAttempts == 0 }, "replacement socket drain")
}

func TestPrivateNumericUDPBootstrap(t *testing.T) {
	w := newTestWorld(t)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = socket.Close()
		testWait(t, done, "private UDP bootstrap listener")
	})
	go func() {
		defer close(done)
		buffer := make([]byte, 65535)
		for {
			n, peer, err := socket.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			var request dnsmessage.Message
			if request.Unpack(buffer[:n]) != nil || len(request.Questions) != 1 {
				continue
			}
			q := request.Questions[0]
			question := testQuestion{testBootstrap, normalize(q.Name.String()), q.Type}
			w.mu.Lock()
			w.requests = append(w.requests, question)
			w.mu.Unlock()
			response := w.respond(question)
			response.ID, response.Response, response.Questions = request.ID, true, request.Questions
			packet, err := response.Pack()
			if err == nil {
				_, _ = socket.WriteToUDP(packet, peer)
			}
		}
	}()
	local, ok := socket.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("expected a UDP socket address")
	}
	actual := local.AddrPort()
	owner := testOwner(t, w, func(o *Options) {
		o.Bootstrap = []netip.AddrPort{actual}
		o.DNS.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if address == actual.String() {
				if network != "udp" {
					return nil, errors.New("fixture does not send truncation")
				}
				return (&net.Dialer{}).DialContext(ctx, network, address)
			}
			return w.dial(ctx, network, address)
		}
	})
	plan := testEnsure(t, owner)
	if len(plan.Servers) != 1 || plan.Servers[0].Address == actual {
		t.Fatalf("numeric bootstrap leaked into qualified data plan: %+v", plan)
	}
	if w.count() != 6 {
		t.Fatalf("private UDP/Pipe qualification count=%d want 6", w.count())
	}
}
