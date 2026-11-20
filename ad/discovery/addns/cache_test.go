package addns

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	adns "github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/observe"
)

type cacheQuestion struct {
	server string
	name   string
	kind   dnsmessage.Type
}

type cacheFixture struct {
	mu      sync.Mutex
	queries []cacheQuestion
	summary []dns.SummaryEvent
	traces  []observe.TraceEvent
	hook    func(context.Context, cacheQuestion, *dnsmessage.Message) error
	workers sync.WaitGroup
	now     atomic.Int64
	dials   atomic.Int32
}

func newCacheFixture(t *testing.T) (*cacheFixture, *adns.Client, *Resolver) {
	return newCacheFixtureWithTimeout(t, 0)
}

func newCacheFixtureWithTimeout(t *testing.T, timeout time.Duration) (*cacheFixture, *adns.Client, *Resolver) {
	return newCacheFixtureWithPolicies(t, timeout, dns.HostPolicies{})
}

func newCacheFixtureWithPolicies(t *testing.T, timeout time.Duration, policies dns.HostPolicies) (*cacheFixture, *adns.Client, *Resolver) {
	t.Helper()
	f := &cacheFixture{}
	f.now.Store(time.Now().UnixNano())
	owner, err := adns.New(adns.Options{
		Domain: "example.test", Bootstrap: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.200:53")},
		QualificationPolicy: adns.QualificationOptimistic, Cadence: time.Minute, MinSpacing: time.Millisecond,
		DNS: dns.Options{HostPolicies: policies, Timeout: timeout, AttemptTimeout: min(timeout, 10*time.Second), DialContext: f.dial, Summary: func(event dns.SummaryEvent) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.summary = append(f.summary, event)
		}, Hooks: observe.Hooks{Trace: func(_ context.Context, event observe.TraceEvent) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.traces = append(f.traces, event)
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := newCached(owner, CacheOptions{}, f.clock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(resolver.Close(t.Context()), owner.Close(t.Context())); err != nil {
			t.Error(err)
		}
		f.workers.Wait()
	})
	return f, owner, resolver
}

func cacheAwait(t *testing.T, condition func() bool) {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(until) {
			t.Fatal("fixture condition did not complete")
		}
		runtime.Gosched()
	}
}

func TestCachedConcurrentWaitersCancellationAndClose(t *testing.T) {
	for _, mode := range []string{"survivor", "cold-survivor", "deadline", "capacity_close"} {
		t.Run(mode, func(t *testing.T) {
			f, _, resolver := newCacheFixture(t)
			// Warm qualification without caching the host being tested.
			if mode != "cold-survivor" {
				if _, _, err := resolver.LookupSRV(t.Context(), "_ldap._tcp.dc._msdcs.example.test"); err != nil {
					t.Fatal(err)
				}
			}
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			f.setHook(func(ctx context.Context, q cacheQuestion, _ *dnsmessage.Message) error {
				if q.name == "dc.example.test" && q.kind == dnsmessage.TypeA && q.server == "192.0.2.53:53" {
					once.Do(func() { close(started) })
					select {
					case <-release:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return nil
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "deadline" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 50*time.Millisecond)
				defer stop()
			}
			results := make(chan error, dns.DefaultMaxOperations)
			go func() { _, err := resolver.LookupHost(ctx, "dc.example.test"); results <- err }()
			<-started
			switch mode {
			case "deadline":
				if err := <-results; !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
				close(release)
			case "capacity_close":
				const callers = dns.DefaultMaxOperations
				startCacheWaiters(t, resolver, results, callers)
				if _, err := resolver.LookupHost(t.Context(), "other.example.test"); !errors.Is(err, dns.ErrCapacity) {
					t.Fatal("cache admission unbounded", err)
				}
				if err := resolver.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
				for range callers {
					if err := <-results; err == nil {
						t.Fatal("closed cache returned successful blocked lookup")
					}
				}
				if _, err := resolver.LookupHost(t.Context(), "dc.example.test"); !errors.Is(err, dns.ErrClosed) {
					t.Fatal(err)
				}
				return
			default:
				startCacheWaiters(t, resolver, results, 2)
				cancel()
				if err := <-results; !errors.Is(err, context.Canceled) {
					t.Fatal("canceled waiter did not return promptly", err)
				}
				close(release)
				if err := <-results; err != nil {
					t.Fatal("canceled waiter broke surviving producer", err)
				}
			}
			f.setHook(nil)
			before := f.count()
			if _, err := resolver.LookupHost(t.Context(), "dc.example.test"); err != nil {
				t.Fatal("cancellation/deadline poisoned later work", err)
			}
			if mode != "deadline" && before != f.count() || mode == "deadline" && f.count() != before+2 {
				t.Fatal("coalescing or canceled result retention incorrect", before, f.count())
			}
		})
	}
}

func startCacheWaiters(t *testing.T, resolver *Resolver, results chan<- error, callers int) {
	t.Helper()
	for range callers - 1 {
		go func() { _, err := resolver.LookupHost(t.Context(), "DC.EXAMPLE.TEST."); results <- err }()
	}
	cacheAwait(t, func() bool { _, waiters := resolver.cached.calls.Snapshot(); return waiters == callers })
}

func TestAliasTTLAndSiteScope(t *testing.T) {
	f, _, resolver := newCacheFixture(t)
	f.setHook(func(_ context.Context, q cacheQuestion, response *dnsmessage.Message) error {
		if q.name == "dc.example.test" && q.server == "192.0.2.53:53" {
			response.Authorities = nil
			response.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: response.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 2},
				Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("target.example.test.")},
			}}
		}
		return nil
	})
	first := cachedLocator(t, resolver, "hq", nil)
	if _, err := first.Locate(t.Context(), discovery.Request{}); err != nil {
		t.Fatal(err)
	}
	before := f.count()
	second := cachedLocator(t, resolver, "remote", nil)
	if _, err := second.Locate(t.Context(), discovery.Request{}); err != nil || f.count() != before+1 {
		t.Fatal("sites mixed SRV keys or repeated common host/aliases", before, f.count(), err)
	}
	before = f.count()
	f.advance(3 * time.Second)
	if _, err := first.Locate(t.Context(), discovery.Request{}); err != nil || f.count() != before+2 {
		t.Fatal("discovery outlived required alias TTL or terminal answers repeated", before, f.count(), err)
	}
}

func TestTopologyGenerationInvalidatesAndOwnersStayIsolated(t *testing.T) {
	f, owner, resolver := newCacheFixture(t)
	locator := cachedLocator(t, resolver, "", nil)
	initial, err := locator.Locate(t.Context(), discovery.Request{})
	if err != nil {
		t.Fatal(err)
	}
	before := f.count()
	f.setHook(func(_ context.Context, q cacheQuestion, response *dnsmessage.Message) error {
		if q.name == "ns.example.test" && q.kind == dnsmessage.TypeA {
			response.Answers[0].Body = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 54}}
		}
		return nil
	})
	time.Sleep(2 * time.Millisecond) // Existing topology minimum refresh spacing.
	if _, refreshErr := owner.Refresh(t.Context()); refreshErr != nil {
		t.Fatal(refreshErr)
	}
	f.workers.Wait()
	afterRefresh := f.count()
	if afterRefresh <= before {
		t.Fatal("explicit DNS refresh performed no work")
	}
	result, err := locator.Locate(t.Context(), discovery.Request{})
	// Canceled racing peers may still be recording a query they already read.
	// Drain fixture peers before comparing another owner's network activity.
	f.workers.Wait()
	// Both still-qualified servers may be raced; negative evidence requires
	// consensus. Each of SRV/A/AAAA must be revalidated, not just replayed.
	if err != nil || f.count() < afterRefresh+3 || f.count() > afterRefresh+6 || result.Generation <= initial.Generation {
		t.Fatal("discovery survived changed DNS generation", afterRefresh, f.count(), err)
	}
	afterDiscovery := f.count()
	if _, err := locator.Locate(t.Context(), discovery.Request{}); err != nil || f.count() != afterDiscovery {
		t.Fatal("new-generation discovery was not reused", err)
	}
	otherFixture, _, otherResolver := newCacheFixture(t)
	other := cachedLocator(t, otherResolver, "", nil)
	if _, err := other.Locate(t.Context(), discovery.Request{}); err != nil || otherFixture.count() == 0 || f.count() != afterDiscovery {
		t.Fatal("instance cache/policy isolation failed", err, "other queries", otherFixture.count(), "original queries", f.count(), "baseline", afterDiscovery)
	}
}

func TestCachedTopologyKeepsHealthAndFailover(t *testing.T) {
	f, _, resolver := newCacheFixture(t)
	f.setHook(func(_ context.Context, q cacheQuestion, response *dnsmessage.Message) error {
		if q.kind == dnsmessage.TypeSRV && q.server == "192.0.2.53:53" {
			response.Answers = append(response.Answers, dnsmessage.Resource{
				Header: response.Answers[0].Header,
				Body:   &dnsmessage.SRVResource{Target: dnsmessage.MustNewName("second.example.test."), Port: 2389},
			})
		}
		return nil
	})
	locator := cachedLocator(t, resolver, "", nil)
	result, err := locator.Locate(t.Context(), discovery.Request{})
	if err != nil || len(result.Candidates) != 2 {
		t.Fatal(result, err)
	}
	failed := result.Candidates[0]
	token, err := locator.BeginAttempt(failed)
	if err != nil {
		t.Fatal(err)
	}
	if finishErr := locator.FinishAttempt(token, &net.DNSError{Err: "unavailable", IsTemporary: true}); finishErr != nil {
		t.Fatal(finishErr)
	}
	before := f.count()
	again, err := locator.Locate(t.Context(), discovery.Request{})
	if err != nil || f.count() != before || again.Generation != result.Generation {
		t.Fatal("route failure forced DNS rediscovery", err)
	}
	var selected bool
	for _, endpoint := range again.Candidates {
		token, err := locator.BeginAttempt(endpoint)
		if errors.Is(err, discovery.ErrBackoff) {
			continue
		}
		if err != nil || endpoint.Address() == failed.Address() {
			t.Fatal("backoff/failover changed", endpoint, err)
		}
		if err := locator.FinishAttempt(token, nil); err != nil {
			t.Fatal(err)
		}
		selected = true
		break
	}
	if !selected {
		t.Fatal("cached topology prevented failover")
	}
}
func (f *cacheFixture) clock() time.Time               { return time.Unix(0, f.now.Load()) }
func (f *cacheFixture) advance(duration time.Duration) { f.now.Add(int64(duration)) }
func (f *cacheFixture) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.queries)
}

func (f *cacheFixture) setHook(hook func(context.Context, cacheQuestion, *dnsmessage.Message) error) {
	f.mu.Lock()
	f.hook = hook
	f.mu.Unlock()
}

func (f *cacheFixture) dial(ctx context.Context, network, server string) (net.Conn, error) {
	if network != "udp" {
		return nil, errors.New("fixture expects UDP")
	}
	f.dials.Add(1)
	left, right := net.Pipe()
	f.workers.Go(func() {
		defer func() { _ = right.Close() }()
		buffer := make([]byte, 65535)
		n, err := right.Read(buffer)
		if err != nil {
			return
		}
		var request dnsmessage.Message
		if request.Unpack(buffer[:n]) != nil || len(request.Questions) != 1 {
			return
		}
		q := request.Questions[0]
		question := cacheQuestion{server, strings.TrimSuffix(q.Name.String(), "."), q.Type}
		response := dnsmessage.Message{Header: dnsmessage.Header{ID: request.ID, Response: true, Authoritative: true}, Questions: request.Questions}
		header := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 300}
		switch q.Type {
		case dnsmessage.TypeNS:
			response.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns.example.test.")}}}
		case dnsmessage.TypeSRV:
			response.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.SRVResource{Target: dnsmessage.MustNewName("dc.example.test."), Port: 1389}}}
		case dnsmessage.TypeA:
			if server == "192.0.2.53:53" {
				header.TTL = 10
			}
			response.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 53}}}}
		case dnsmessage.TypeAAAA:
			ttl := uint32(10)
			if server == "192.0.2.200:53" {
				ttl = 300
			}
			response.Authorities = []dnsmessage.Resource{cacheSOA(ttl)}
		case dnsmessage.TypeSOA:
			response.Answers = []dnsmessage.Resource{cacheSOA(300)}
		case dnsmessage.TypeCNAME, dnsmessage.TypePTR, dnsmessage.TypeMX, dnsmessage.TypeTXT, dnsmessage.TypeOPT,
			dnsmessage.TypeSVCB, dnsmessage.TypeHTTPS, dnsmessage.TypeWKS, dnsmessage.TypeHINFO, dnsmessage.TypeMINFO,
			dnsmessage.TypeAXFR, dnsmessage.TypeALL:
			// Leave these unmodeled question types unanswered in the fixture.
		}
		f.mu.Lock()
		f.queries = append(f.queries, question)
		hook := f.hook
		f.mu.Unlock()
		if hook != nil && hook(ctx, question, &response) != nil {
			return
		}
		body, err := response.Pack()
		if err != nil {
			return
		}
		_, _ = right.Write(body)
	})
	return left, nil
}

func cacheSOA(ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name: dnsmessage.MustNewName("example.test."),
			Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: ttl,
		},
		Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.example.test."), MBox: dnsmessage.MustNewName("hostmaster.example.test."), MinTTL: ttl},
	}
}

func cachedLocator(t *testing.T, resolver *Resolver, site string, hook func(discovery.InventoryEvent)) *discovery.Locator {
	t.Helper()
	locator, err := discovery.New(discovery.Options{Domain: "example.test", Site: site, Resolver: resolver, Inventory: hook})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := locator.Close(t.Context()); err != nil {
			t.Error(err)
		}
	})
	return locator
}

func TestCachedDiscoveryReusesTopologyAndAddressesWithoutWireObservations(t *testing.T) {
	f, _, resolver := newCacheFixture(t)
	var publications, advertisements atomic.Int32
	locator := cachedLocator(t, resolver, "", func(event discovery.InventoryEvent) {
		if event.Published {
			publications.Add(1)
		} else {
			advertisements.Add(1)
		}
	})
	first, err := locator.Locate(t.Context(), discovery.Request{})
	if err != nil {
		t.Fatal(err)
	}
	before := f.count()
	second, err := locator.Locate(t.Context(), discovery.Request{})
	if err != nil || second.Generation != first.Generation || f.count() != before ||
		publications.Load() != 1 || advertisements.Load() != 1 {
		t.Fatal("fresh sequential discovery performed work or republished inventory", first, second, before, f.count(), err)
	}
	token, err := locator.BeginAttempt(first.Candidates[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := locator.FinishAttempt(token, &net.DNSError{Err: "synthetic unavailable", IsTemporary: true}); err != nil {
		t.Fatal(err)
	}
	health := locator.Inventory().LDAP.Candidates[0].Health
	if _, err := locator.Locate(t.Context(), discovery.Request{}); err != nil ||
		locator.Inventory().LDAP.Candidates[0].Health != health || f.count() != before {
		t.Fatal("cached topology reset route backoff", err)
	}
	if _, err := locator.Locate(t.Context(), discovery.Request{Role: discovery.RoleKerberos}); err != nil {
		t.Fatal(err)
	}
	if f.count() != before+1 {
		t.Fatal("LDAP/Kerberos did not share DC A/AAAA answers", before, f.count())
	}
	f.mu.Lock()
	summaries, traces := len(f.summary), len(f.traces)
	f.mu.Unlock()
	if _, err := resolver.LookupHost(t.Context(), "DC.EXAMPLE.TEST."); err != nil || f.count() != before+1 {
		t.Fatal("adapter bypassed its question cache", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.summary) != summaries {
		t.Fatal("cache hit replayed wire summary")
	}
	for _, event := range f.traces[traces:] {
		if event.Kind == observe.ExchangeTrace {
			t.Fatal("cache hit replayed wire trace", event)
		}
	}
}

func TestCachedDiscoveryTTLZeroTTLAndRefresh(t *testing.T) {
	for _, zero := range []bool{false, true} {
		t.Run(strconv.FormatBool(zero), func(t *testing.T) {
			f, _, resolver := newCacheFixture(t)
			if zero {
				f.setHook(func(_ context.Context, q cacheQuestion, response *dnsmessage.Message) error {
					if q.server == "192.0.2.53:53" && q.kind == dnsmessage.TypeA {
						response.Answers[0].Header.TTL = 0
					}
					return nil
				})
			}
			locator := cachedLocator(t, resolver, "", nil)
			if _, err := locator.Locate(t.Context(), discovery.Request{}); err != nil {
				t.Fatal(err)
			}
			before := f.count()
			if !zero {
				f.advance(11 * time.Second)
			}
			if _, err := locator.Locate(t.Context(), discovery.Request{}); err != nil {
				t.Fatal(err)
			}
			if f.count() != before+2 && !zero || zero && f.count() != before+1 {
				t.Fatal("TTL/zero-TTL did not control actual data questions", before, f.count(), zero)
			}
			before = f.count()
			if _, err := locator.Locate(t.Context(), discovery.Request{Refresh: true}); err != nil {
				t.Fatal(err)
			}
			if f.count() != before+3 {
				t.Fatal("explicit refresh did not invalidate SRV and addresses", before, f.count())
			}
		})
	}
}

func TestCachedNegativeAndTransientFailures(t *testing.T) {
	f, _, resolver := newCacheFixture(t)
	var fail atomic.Bool
	f.setHook(func(_ context.Context, q cacheQuestion, response *dnsmessage.Message) error {
		if q.name != "absent.example.test" {
			return nil
		}

		response.Answers = nil
		response.Authorities = []dnsmessage.Resource{cacheSOA(2)}
		response.RCode = dnsmessage.RCodeNameError
		if fail.Load() {
			return io.ErrUnexpectedEOF
		}
		return nil
	})
	for range 2 {
		if _, err := resolver.LookupHost(t.Context(), "absent.example.test"); !errors.Is(err, dns.ErrNotFound) {
			t.Fatal(err)
		} else {
			var receipt *adns.ResolutionError
			if errors.As(err, &receipt) {
				t.Fatal("negative cache exposes an owner-bound wire receipt")
			}
		}
	}
	before := f.count()
	f.advance(3 * time.Second)
	if _, err := resolver.LookupHost(t.Context(), "absent.example.test"); !errors.Is(err, dns.ErrNotFound) || f.count() != before+2 {
		t.Fatal("authoritative negative TTL ignored", err, before, f.count())
	}
	resolver.Invalidate("absent.example.test")
	fail.Store(true)
	if _, err := resolver.LookupHost(t.Context(), "absent.example.test"); err == nil {
		t.Fatal("transport failure hidden by stale data")
	}
	fail.Store(false)
	// DNS endpoint health retains its existing short backoff. Fresh topology
	// does not erase it; retry after that interval rather than changing health.
	time.Sleep(1100 * time.Millisecond)
	if _, err := resolver.LookupHost(t.Context(), "absent.example.test"); !errors.Is(err, dns.ErrNotFound) {
		t.Fatal("failed attempt poisoned later resolution", err)
	}
}

func TestFailedWholeHostLookupDoesNotPublishPartialQuestions(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(strconv.FormatBool(canceled), func(t *testing.T) {
			f, _, resolver := newCacheFixture(t)
			if _, _, err := resolver.LookupSRV(t.Context(), "_ldap._tcp.dc._msdcs.example.test"); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.setHook(func(work context.Context, q cacheQuestion, response *dnsmessage.Message) error {
				if q.name == "dc.example.test" && q.kind == dnsmessage.TypeAAAA {
					if canceled {
						cancel()
						<-work.Done()
						return work.Err()
					}
					// Resource limits still reject the whole host result.
					response.Answers = make([]dnsmessage.Resource, dns.DefaultMaxRecords+1)
					for index := range response.Answers {
						response.Answers[index] = dnsmessage.Resource{
							Header: dnsmessage.ResourceHeader{Name: response.Questions[0].Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET},
							Body:   &dnsmessage.AAAAResource{},
						}
					}
				}
				return nil
			})
			if addresses, err := resolver.LookupHost(ctx, "dc.example.test"); err == nil || len(addresses) != 0 {
				t.Fatal("partial host lookup returned success", addresses, err)
			}
			f.setHook(nil)
			before := f.count()
			if _, err := resolver.LookupHost(t.Context(), "dc.example.test"); err != nil || f.count() != before+2 {
				t.Fatal("failed aggregate published partial successful questions", before, f.count(), err)
			}
		})
	}
}

func TestIPv4OnlyDCDiscoveryWithMalformedAAAA(t *testing.T) {
	testSingleFamilyDCDiscovery(t, dnsmessage.TypeAAAA)
}

func TestIPv6OnlyDCDiscoveryWithMalformedA(t *testing.T) {
	testSingleFamilyDCDiscovery(t, dnsmessage.TypeA)
}

func testSingleFamilyDCDiscovery(t *testing.T, failedKind dnsmessage.Type) {
	t.Helper()
	for _, cached := range []bool{false, true} {
		t.Run(strconv.FormatBool(cached), func(t *testing.T) {
			f, owner, resolver := newCacheFixture(t)
			if !cached {
				var err error
				resolver, err = New(owner)
				if err != nil {
					t.Fatal(err)
				}
			}
			f.setHook(func(_ context.Context, q cacheQuestion, response *dnsmessage.Message) error {
				//nolint:exhaustive // Only the two host address families need overrides.
				switch q.kind {
				case failedKind:
					response.Answers, response.Authorities = nil, nil
				case dnsmessage.TypeAAAA:
					response.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: response.Questions[0].Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::53").As16()},
					}}
				}
				return nil
			})
			locator := cachedLocator(t, resolver, "", nil)
			for _, role := range []discovery.Role{discovery.RoleLDAP, discovery.RoleKerberos} {
				result, err := locator.Locate(t.Context(), discovery.Request{Role: role})
				if err != nil || len(result.Candidates) == 0 {
					t.Fatal("family failure prevented DC/KDC discovery", role, result, err)
				}
				for _, endpoint := range result.Candidates {
					if len(endpoint.Addresses) != 1 || endpoint.Addresses[0].Is4() != (failedKind == dnsmessage.TypeAAAA) {
						t.Fatal("discovery lost single-family DC addresses", endpoint)
					}
				}
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			found := false
			for _, event := range f.summary {
				if event.Name == "dc.example.test." && event.Type == failedKind && event.Outcome == dns.SummaryFailed {
					found = true
				}
			}
			if !found {
				t.Fatal("discovery erased malformed family diagnostic")
			}
		})
	}
}

func TestCachedOptionsInventoryAndBorrowedOwnership(t *testing.T) {
	if _, err := NewCached(nil, CacheOptions{}); err == nil {
		t.Fatal("nil DNS owner accepted")
	}
	_, owner, resolver := newCacheFixture(t)
	for _, limits := range []CacheOptions{{MaxEntries: -1}, {MaxBytes: -1}, {MaxEntries: int(^uint(0) >> 1)}, {MaxBytes: int(^uint(0) >> 1)}} {
		if _, err := NewCached(owner, limits); !errors.Is(err, dns.ErrInvalidOptions) {
			t.Fatal("invalid bounds accepted", limits, err)
		}
	}
	if err := resolver.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if snapshot := owner.Snapshot(); snapshot.Closed {
		t.Fatal("cache closed borrowed DNS owner")
	}
	if _, err := owner.LookupHost(t.Context(), "dc.example.test"); err != nil {
		t.Fatal("adapter close affected borrowed owner", err)
	}
}

func TestSRVAndZeroAliasDependencies(t *testing.T) {
	for _, kind := range []string{"srv", "zero-srv", "zero-external-alias"} {
		t.Run(kind, func(t *testing.T) {
			f, _, resolver := newCacheFixture(t)
			f.setHook(func(_ context.Context, q cacheQuestion, response *dnsmessage.Message) error {
				if q.server != "192.0.2.53:53" {
					return nil
				}
				if q.kind == dnsmessage.TypeSRV && kind != "zero-external-alias" {
					response.Answers[0].Header.TTL = 2
					if kind == "zero-srv" {
						response.Answers[0].Header.TTL = 0
					}
				}
				if kind == "zero-external-alias" {
					if q.name == "dc.example.test" {
						response.Authorities = nil
						response.Answers = []dnsmessage.Resource{{
							Header: dnsmessage.ResourceHeader{Name: response.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET},
							Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("target.external.test.")},
						}}
					}
					if q.name == "target.external.test" && q.kind == dnsmessage.TypeAAAA {
						response.Authorities[0].Header.Name = dnsmessage.MustNewName("external.test.")
					}
				}
				return nil
			})
			locator := cachedLocator(t, resolver, "", nil)
			if _, err := locator.Locate(t.Context(), discovery.Request{}); err != nil {
				t.Fatal(err)
			}
			before := f.count()
			if kind == "srv" {
				f.advance(3 * time.Second)
			}
			want := before + 1
			if kind == "zero-external-alias" {
				want = before + 2
			}
			if _, err := locator.Locate(t.Context(), discovery.Request{}); err != nil || f.count() != want {
				t.Fatal("topology outlived SRV/zero alias dependency", before, f.count(), want, err)
			}
		})
	}
}

func TestInvalidationDoesNotPublishLateQuestions(t *testing.T) {
	f, _, resolver := newCacheFixture(t)
	if _, _, err := resolver.LookupSRV(t.Context(), "_ldap._tcp.dc._msdcs.example.test"); err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	var changed atomic.Bool
	var blocked atomic.Bool
	f.setHook(func(ctx context.Context, q cacheQuestion, response *dnsmessage.Message) error {
		if q.name != "dc.example.test" {
			return nil
		}
		if q.kind == dnsmessage.TypeA && changed.Load() {
			response.Answers[0].Body = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 99}}
		}
		if q.kind == dnsmessage.TypeAAAA && blocked.CompareAndSwap(false, true) {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	type result struct {
		addresses []string
		err       error
	}
	late := make(chan result, 1)
	go func() {
		addresses, err := resolver.LookupHost(t.Context(), "dc.example.test")
		late <- result{addresses, err}
	}()
	<-started
	resolver.Invalidate("dc.example.test")
	changed.Store(true)
	if addresses, err := resolver.LookupHost(t.Context(), "dc.example.test"); err != nil ||
		len(addresses) != 1 || addresses[0] != "192.0.2.99" {
		t.Fatal("fresh caller joined invalidated producer", addresses, err)
	}
	close(release)
	if prior := <-late; prior.err != nil || len(prior.addresses) != 1 || prior.addresses[0] != "192.0.2.53" {
		t.Fatal("overlapping validated operation changed", prior)
	}
	before := f.count()
	if addresses, err := resolver.LookupHost(t.Context(), "dc.example.test"); err != nil ||
		len(addresses) != 1 || addresses[0] != "192.0.2.99" || before != f.count() {
		t.Fatal("late old publication replaced fresh cache state", addresses, err)
	}
}

func TestCachedExpiryDoesNotServeStaleAndRefreshRetires(t *testing.T) {
	f, _, resolver := newCacheFixture(t)
	var retired atomic.Int64
	locator := cachedLocator(t, resolver, "", func(event discovery.InventoryEvent) {
		retired.Add(int64(len(event.Retired)))
	})
	first, err := locator.Locate(t.Context(), discovery.Request{})
	if err != nil {
		t.Fatal(err)
	}
	token, err := locator.BeginAttempt(first.Candidates[0])
	if err != nil {
		t.Fatal(err)
	}
	f.advance(11 * time.Second)
	f.setHook(func(_ context.Context, q cacheQuestion, response *dnsmessage.Message) error {
		if q.name == "dc.example.test" && q.kind == dnsmessage.TypeA {
			response.RCode = dnsmessage.RCodeRefused
			response.Answers = nil
		}
		return nil
	})
	if result, locateErr := locator.Locate(t.Context(), discovery.Request{}); locateErr == nil || len(result.Candidates) != 0 {
		t.Fatal("expired topology became stale-on-error success", result, locateErr)
	}
	f.setHook(func(_ context.Context, q cacheQuestion, response *dnsmessage.Message) error {
		if q.kind == dnsmessage.TypeSRV {
			if len(response.Answers) == 0 {
				return errors.New("fixture SRV reply is missing its answer")
			}
			record, ok := response.Answers[0].Body.(*dnsmessage.SRVResource)
			if !ok || record == nil {
				return errors.New("fixture SRV reply has an unexpected answer type")
			}
			record.Target = dnsmessage.MustNewName("replacement.example.test.")
		}
		return nil
	})
	// Respect existing resolver backoff after REFUSED; refreshing discovery
	// is not permitted to reset endpoint health.
	time.Sleep(1100 * time.Millisecond)
	next, err := locator.Locate(t.Context(), discovery.Request{Refresh: true})
	if err != nil || len(next.Candidates) != 1 || next.Candidates[0].FQDN != "replacement.example.test" || retired.Load() != 1 {
		t.Fatal("refresh failed to retire prior cached controller", next, err, retired.Load())
	}
	health := locator.Inventory().LDAP.Candidates[0].Health
	if err := locator.FinishAttempt(token, errors.New("late retired attempt")); err != nil {
		t.Fatal(err)
	}
	before := f.count()
	if _, err := locator.Locate(t.Context(), discovery.Request{}); err != nil ||
		f.count() != before || locator.Inventory().LDAP.Candidates[0].Health != health {
		t.Fatal("late retired health affected new cached topology", err)
	}
}
