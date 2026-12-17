package addns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

type d3QueryOutcome struct {
	result dns.Result
	err    error
}

func d3QueryAsync(ctx context.Context, c *Client, name string) <-chan d3QueryOutcome {
	done := make(chan d3QueryOutcome, 1)
	go func() {
		r, err := c.Query(ctx, name, dnsmessage.TypeA)
		done <- d3QueryOutcome{r, err}
	}()
	return done
}

func d3Receive(t *testing.T, done <-chan d3QueryOutcome) d3QueryOutcome {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(d3Wait):
		t.Fatal("query did not drain")
		return d3QueryOutcome{}
	}
}

func d3FirstAddressRecord(t *testing.T, result dns.Result) *dnsmessage.AResource {
	t.Helper()
	if result.Message == nil || len(result.Message.Answers) == 0 {
		t.Fatal("expected a DNS answer", result)
	}
	record, ok := result.Message.Answers[0].Body.(*dnsmessage.AResource)
	if !ok || record == nil {
		t.Fatal("expected an A record", result.Message.Answers[0])
	}
	return record
}

func d3Warm(t *testing.T, c *Client) TopologyResult {
	t.Helper()
	r, err := c.Refresh(context.Background())
	if err != nil || r.Qualified == 0 || !r.MembershipComplete || r.LastProbes == 0 || r.LastAttempts == 0 {
		t.Fatalf("refresh evidence=%+v error=%v", r, err)
	}
	return r
}

func TestD3ConstructorNoIOAndPreflight(t *testing.T) {
	f := d3NewFixture(t)
	o := f.options()
	o.Domain = "AD.Example."
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	o.Bootstrap[0] = d3Three
	if c.options.Domain != d3Domain || c.options.Bootstrap[0] != d3Bootstrap {
		t.Fatal("constructor did not normalize and copy configuration")
	}
	for _, input := range []struct {
		name string
		kind dnsmessage.Type
	}{
		{"", dnsmessage.TypeA},
		{"bad..name", dnsmessage.TypeA},
		{"host.example", dnsmessage.TypeALL},
		{"host.example", dnsmessage.TypeAXFR},
		{"nonascii-é.example", dnsmessage.TypeA},
		{strings.Repeat("a", 64) + ".example", dnsmessage.TypeA},
	} {
		if _, err := c.Query(context.Background(), input.name, input.kind); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("Query(%q,%v): %v", input.name, input.kind, err)
		}
	}
	if _, err := c.LookupHost(context.Background(), "bad..name"); !errors.Is(err, ErrInvalidOptions) {
		t.Fatal(err)
	}
	if _, err := c.LookupSRV(context.Background(), "bad..name"); !errors.Is(err, ErrInvalidOptions) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Query(ctx, "valid.example", dnsmessage.TypeA); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if f.dials.Load() != 0 || len(f.trace()) != 0 || c.Snapshot().ActiveOperations != 0 {
		t.Fatal("constructor/preflight did I/O or registered work")
	}
	cases := map[string]func(*Options){
		"domain": func(o *Options) { o.Domain = "" }, "numeric-domain": func(o *Options) { o.Domain = "192.0.2.1" },
		"probe": func(o *Options) { o.RecursionProbeZone = "" }, "probe-in-ad": func(o *Options) { o.RecursionProbeZone = "probe." + d3Domain },
		"site":                   func(o *Options) { o.Site = "bad.site" },
		"unspecified":            func(o *Options) { o.Bootstrap = []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:53")} },
		"port":                   func(o *Options) { o.Bootstrap = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:0")} },
		"data-servers-forbidden": func(o *Options) { o.DNS.Servers = []netip.AddrPort{d3One} },
		"candidates":             func(o *Options) { o.MaxCandidates = 4097 }, "addresses": func(o *Options) { o.MaxAddressesPerCandidate = 65 },
		"probes": func(o *Options) { o.ConcurrentProbes = 33 }, "operations": func(o *Options) { o.DNS.MaxOperations = 1025 },
		"attempts": func(o *Options) { o.DNS.MaxAttempts = 129 }, "negative-attempts": func(o *Options) { o.DNS.MaxAttempts = -1 },
		"selected": func(o *Options) { o.DNS.MaxServers = 129 }, "aliases": func(o *Options) { o.DNS.MaxAliases = 17 },
		"records": func(o *Options) { o.DNS.MaxRecords = 8193 }, "message": func(o *Options) { o.DNS.MaxMessageBytes = 65536 },
		"spacing": func(o *Options) { o.MinSpacing = 11 * time.Second }, "stale": func(o *Options) { o.MaxStale = 9 * time.Second },
		"refresh": func(o *Options) { o.RefreshTimeout = 5 * time.Second }, "timeout": func(o *Options) { o.DNS.Timeout = 31 * time.Second },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			o := f.options()
			mutate(&o)
			client, err := New(o)
			if client != nil {
				_ = client.Close(context.Background())
			}
			if !errors.Is(err, ErrInvalidOptions) {
				t.Fatalf("invalid options accepted: %v", err)
			}
		})
	}
	if f.dials.Load() != 0 {
		t.Fatal("invalid options caused I/O")
	}
}

func TestD3AllNamesUseQualifiedPoolAndRecursivePolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ra, aa bool
		code   dnsmessage.RCode
		want   error
	}{
		{"inside." + d3Domain, false, true, dnsmessage.RCodeSuccess, nil},
		{"outside.example", true, false, dnsmessage.RCodeSuccess, nil},
		{"outside.example", false, false, dnsmessage.RCodeSuccess, ErrUnavailable},
		{"outside.example", true, true, dnsmessage.RCodeSuccess, nil},
		{"outside.example", false, true, dnsmessage.RCodeSuccess, ErrUnavailable},
		{"outside.example", true, false, dnsmessage.RCodeRefused, ErrUnavailable},
		{"outside.example", true, false, dnsmessage.RCodeServerFailure, ErrUnavailable},
	} {
		t.Run(fmt.Sprintf("%s/ra=%v/aa=%v/code=%d", tc.name, tc.ra, tc.aa, tc.code), func(t *testing.T) {
			f := d3NewFixture(t)
			c := d3Client(t, f, nil)
			d3Warm(t, c)
			f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
				if !q.control() {
					m.RecursionAvailable, m.Authoritative, m.RCode = tc.ra, tc.aa, tc.code
				}
				return nil
			})
			r, err := c.Query(context.Background(), tc.name, dnsmessage.TypeA)
			if tc.want == nil && (err != nil || r.Message == nil) || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("result=%+v err=%v want=%v", r, err, tc.want)
			}
			for _, q := range f.trace() {
				if !q.control() && q.server != d3One {
					t.Fatalf("data leaked to %s", q.server)
				}
			}
		})
	}
	t.Run("no-qualified-no-bootstrap-fallback", func(t *testing.T) {
		f := d3NewFixture(t)
		f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
			if strings.HasSuffix(q.name, "."+d3Probe) {
				m.RecursionAvailable = false
			}
			return nil
		})
		c := d3Client(t, f, nil)
		r, err := c.Query(context.Background(), "external.example", dnsmessage.TypeA)
		if !errors.Is(err, ErrUnavailable) || r.Message != nil || f.count("external.example", dnsmessage.TypeA) != 0 {
			t.Fatalf("fallback result=%+v err=%v trace=%+v", r, err, f.trace())
		}
	})
}

func TestD3ColdSharedRefreshFreshIdenticalData(t *testing.T) {
	f := d3NewFixture(t)
	c := d3Client(t, f, func(o *Options) { o.DNS.MaxOperations = 8 })
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.setHook(func(ctx context.Context, q d3Question, _ *dnsmessage.Message) error {
		if q.server == d3Bootstrap && q.name == d3Domain && q.kind == dnsmessage.TypeNS {
			once.Do(func() { close(entered) })
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	first := d3QueryAsync(context.Background(), c, "same.external.example")
	d3Await(t, entered, "cold producer")
	calls := []<-chan d3QueryOutcome{first}
	for range 5 {
		calls = append(calls, d3QueryAsync(context.Background(), c, "same.external.example"))
	}
	d3Eventually(t, func() bool { return c.Snapshot().ActiveOperations == 6 }, "admitted refresh waiters")
	close(release)
	for _, done := range calls {
		if r := d3Receive(t, done); r.err != nil {
			t.Fatal(r.err)
		}
	}
	if f.count(d3Domain, dnsmessage.TypeNS) != 1 || f.count("same.external.example", dnsmessage.TypeA) != 6 {
		t.Fatalf("cold work was not one producer/six data exchanges: %+v", f.trace())
	}
	// A fresh identical invocation must neither join another data lookup nor reuse its answer.
	before := len(f.trace())
	for range 2 {
		if _, err := c.Query(context.Background(), "same.external.example", dnsmessage.TypeA); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.trace()) != before+2 {
		t.Fatal("fresh data work reused answers")
	}
}

func TestD3HostCompletenessAndAliases(t *testing.T) {
	for _, tc := range []struct {
		name      string
		a, aaaa   string
		want      error
		addresses int
	}{
		{"both-positive", "positive", "positive", nil, 2},
		{"v4-only", "positive", "nodata", nil, 1},
		{"v6-only", "nodata", "positive", nil, 1},
		{"nodata", "nodata", "nodata", ErrNoData, 0},
		{"nxdomain", "nx", "nx", ErrNotFound, 0},
		{"positive-nx", "positive", "nx", nil, 1},
		{"mixed-negatives", "nx", "nodata", ErrInconsistent, 0},
		{"incomplete-family", "positive", "fail", nil, 1},
		{"nx-positive", "nx", "positive", nil, 1},
		{"failed-A", "fail", "positive", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := d3NewFixture(t)
			c := d3Client(t, f, nil)
			d3Warm(t, c)
			f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
				if q.control() {
					return nil
				}
				mode := tc.a
				if q.kind == dnsmessage.TypeAAAA {
					mode = tc.aaaa
				}
				switch mode {
				case "positive":
					if q.kind == dnsmessage.TypeAAAA {
						m.Answers = []dnsmessage.Resource{d3RR(q.name, &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::9").As16()})}
					}
				case "nodata":
					d3Negative(m, q.name, dnsmessage.RCodeSuccess)
				case "nx":
					d3Negative(m, q.name, dnsmessage.RCodeNameError)
				case "fail":
					m.RCode = dnsmessage.RCodeServerFailure
				}
				return nil
			})
			r, err := c.LookupHost(context.Background(), "host.external.example")
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) || len(r.Addresses) != tc.addresses {
				t.Fatalf("host=%+v err=%v want=%v", r, err, tc.want)
			}
			if err != nil && (r.Canonical != "" || len(r.Answers) != 0) {
				t.Fatal("partial host published")
			}
			answers := 2
			if tc.aaaa == "fail" || tc.a == "fail" {
				answers = 1
			}
			if tc.want == nil && (r.Canonical != "host.external.example." || len(r.Answers) != answers) {
				t.Fatalf("missing per-family metadata: %+v", r)
			}
			if tc.want == nil && (tc.aaaa != "positive" || tc.a != "positive") && len(r.Issues) == 0 {
				t.Fatal("lost partial-family evidence")
			}
		})
	}
	t.Run("external-alias-stays-ad", func(t *testing.T) {
		f := d3NewFixture(t)
		c := d3Client(t, f, nil)
		d3Warm(t, c)
		f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
			if q.name == "alias."+d3Domain {
				m.Answers = []dnsmessage.Resource{d3RR(q.name, &dnsmessage.CNAMEResource{CNAME: d3Name("terminal.external.example")})}
			}
			return nil
		})
		r, err := c.LookupHost(context.Background(), "alias."+d3Domain)
		if err != nil || r.Canonical != "terminal.external.example." || len(r.Answers) != 4 {
			t.Fatalf("alias=%+v err=%v", r, err)
		}
		for _, q := range f.trace() {
			if !q.control() && q.server != d3One {
				t.Fatalf("alias fallback: %+v", q)
			}
		}
		if f.count("terminal.external.example", dnsmessage.TypeA) != 1 || f.count("terminal.external.example", dnsmessage.TypeAAAA) != 1 {
			t.Fatal("alias terminal families missing")
		}
	})
	t.Run("shared-family-alias-budget", func(t *testing.T) {
		f := d3NewFixture(t)
		c := d3Client(t, f, func(o *Options) { o.DNS.MaxAliases = 1 })
		d3Warm(t, c)
		f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
			if q.name == "alias.external.example" {
				m.Answers = []dnsmessage.Resource{d3RR(q.name, &dnsmessage.CNAMEResource{CNAME: d3Name("terminal.external.example")})}
			}
			return nil
		})
		r, err := c.LookupHost(context.Background(), "alias.external.example")
		if !errors.Is(err, ErrCapacity) || len(r.Addresses) != 0 {
			t.Fatalf("shared alias accounting=%+v %v", r, err)
		}
	})
}

func TestD3SRVPropertiesAndServiceDisabled(t *testing.T) {
	for _, mode := range []string{"usable", "disabled", "mixed"} {
		t.Run(mode, func(t *testing.T) {
			f := d3NewFixture(t)
			c := d3Client(t, f, nil)
			d3Warm(t, c)
			name := "_custom._tcp.external.example"
			f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
				if q.name == name && mode != "usable" {
					disabled := d3RR(q.name, &dnsmessage.SRVResource{Target: d3Name(".")})
					if mode == "mixed" {
						m.Answers = append(m.Answers, disabled)
					} else {
						m.Answers = []dnsmessage.Resource{disabled}
					}
				}
				return nil
			})
			r, err := c.LookupSRV(context.Background(), name)
			switch mode {
			case "usable":
				if err != nil || len(r.Records) != 1 || *r.Records[0] != (net.SRV{Target: "target.external.example.", Port: 8443, Priority: 7, Weight: 19}) || r.Canonical != name+"." || len(r.Answers) != 1 {
					t.Fatalf("SRV=%+v err=%v", r, err)
				}
			case "disabled":
				var failure *dns.Failure
				if !errors.Is(err, ErrNoData) || !errors.As(err, &failure) || failure.Stage != "service_disabled" {
					t.Fatalf("disabled reason=%v", err)
				}
			case "mixed":
				if !errors.Is(err, ErrInconsistent) {
					t.Fatal(err)
				}
			}
			if err != nil && len(r.Records) != 0 {
				t.Fatal("partial SRV published")
			}
			if f.count("target.external.example", dnsmessage.TypeA) != 0 || f.count("target.external.example", dnsmessage.TypeAAAA) != 0 {
				t.Fatal("SRV unexpectedly resolved target")
			}
		})
	}
}

func TestD3CopiedResultsSnapshotsAndRedactedHooks(t *testing.T) {
	f := d3NewFixture(t)
	c := d3Client(t, f, nil)
	top := d3Warm(t, c)
	top.Servers[0].Address = d3Three
	r, err := c.Query(context.Background(), "secret.external.example", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	d3FirstAddressRecord(t, r).A = [4]byte{1, 1, 1, 1}
	r.Answers[0].Server = d3Three
	s := c.Snapshot()
	s.Topology.Servers[0].Address = d3Three
	s.Data.Servers[0].Server = d3Three
	again, err := c.Query(context.Background(), "secret.external.example", dnsmessage.TypeA)
	if err != nil || d3FirstAddressRecord(t, again).A != [4]byte{198, 51, 100, 9} || again.Answers[0].Server != d3One || c.Snapshot().Topology.Servers[0].Address != d3One || c.Snapshot().Data.Servers[0].Server != d3One {
		t.Fatalf("caller mutation leaked: %+v err=%v", again, err)
	}
	host, err := c.LookupHost(context.Background(), "copy.external.example")
	if err != nil {
		t.Fatal(err)
	}
	host.Addresses[0] = netip.MustParseAddr("203.0.113.1")
	hostAgain, err := c.LookupHost(context.Background(), "copy.external.example")
	if err != nil || hostAgain.Addresses[0] != netip.MustParseAddr("198.51.100.9") {
		t.Fatal("host slice aliased")
	}
	srv, err := c.LookupSRV(context.Background(), "_copy._tcp.external.example")
	if err != nil {
		t.Fatal(err)
	}
	srv.Records[0].Port = 1
	srvAgain, err := c.LookupSRV(context.Background(), "_copy._tcp.external.example")
	if err != nil || srvAgain.Records[0].Port != 8443 {
		t.Fatal("SRV pointer aliased")
	}
	f.mu.Lock()
	events := append([]dns.Event(nil), f.events...)
	f.mu.Unlock()
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.Stage] = true
		if strings.Contains(fmt.Sprintf("%+v", e), "secret.external.example") {
			t.Fatal("hook leaked query name")
		}
		if e.Stage == "attempt" && (!e.Server.IsValid() || e.Kind == 0) {
			t.Fatalf("hook missing bounded attribution: %+v", e)
		}
	}
	for _, stage := range []string{"attempt", "probe_attempt", "qualification", "topology_refresh"} {
		if !seen[stage] {
			t.Errorf("missing %s hook", stage)
		}
	}
	typ := reflect.TypeOf(dns.Event{})
	for i := 0; i < typ.NumField(); i++ {
		if strings.Contains(strings.ToLower(typ.Field(i).Name), "name") || strings.Contains(strings.ToLower(typ.Field(i).Name), "payload") {
			t.Fatal("nonredacted hook schema")
		}
	}
}

func TestD3LatePublicationContributorTokens(t *testing.T) {
	for _, change := range []string{"addition", "unused-removal", "retirement", "reintroduction", "expiry"} {
		for _, negative := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/negative=%v", change, negative), func(t *testing.T) {
				f := d3NewFixture(t)
				if change == "unused-removal" {
					f.setMembers(d3One, d3Two)
				}
				c := d3Client(t, f, func(o *Options) { o.DNS.ConcurrentServers = 1 })
				old := d3Warm(t, c)
				entered, release := make(chan struct{}), make(chan struct{})
				var once sync.Once
				f.setHook(func(ctx context.Context, q d3Question, m *dnsmessage.Message) error {
					if !q.control() {
						if negative {
							d3Negative(m, q.name, dnsmessage.RCodeNameError)
						}
						if q.server == d3One {
							once.Do(func() { close(entered) })
							select {
							case <-release:
							case <-ctx.Done():
								return ctx.Err()
							}
						}
					}
					return nil
				})
				done := d3QueryAsync(context.Background(), c, "late.external.example")
				d3Await(t, entered, "late response")
				f.advance(time.Second)
				switch change {
				case "addition":
					f.setMembers(d3One, d3Two)
					d3Warm(t, c)
				case "unused-removal":
					f.setMembers(d3One)
					d3Warm(t, c)
				case "retirement", "reintroduction":
					f.setMembers(d3Two)
					d3Warm(t, c)
					if change == "reintroduction" {
						f.advance(time.Second)
						f.setMembers(d3One)
						fresh := d3Warm(t, c)
						if fresh.Servers[0].Token == old.Servers[0].Token {
							t.Fatal("reintroduced endpoint retained token")
						}
					}
				case "expiry":
					f.advance(time.Minute)
				}
				close(release)
				out := d3Receive(t, done)
				d3CheckLatePublication(t, change, negative, out)
				n := f.count("late.external.example", dnsmessage.TypeA)
				if n > len(old.Servers) {
					t.Fatalf("transparent replay: %d questions for old plan %d", n, len(old.Servers))
				}
			})
		}
	}
}

func d3CheckLatePublication(t *testing.T, change string, negative bool, out d3QueryOutcome) {
	t.Helper()
	switch {
	case change == "unused-removal" && negative:
		// Every endpoint contributed to the pinned negative proof.
		if !errors.Is(out.err, ErrTopologyChanged) {
			t.Fatalf("withdrawn negative contributor accepted: %v", out.err)
		}
	case change == "addition" && negative:
		if !errors.Is(out.err, ErrNotFound) {
			t.Fatalf("retained negative rejected: %v", out.err)
		}
	case change == "addition" || change == "unused-removal":
		if out.err != nil || out.result.Message == nil {
			t.Fatalf("retained contributor rejected: %v", out.err)
		}
	default:
		if !errors.Is(out.err, ErrTopologyChanged) || out.result.Message != nil || errors.Is(out.err, ErrNotFound) {
			t.Fatalf("ineligible publication result=%+v err=%v", out.result, out.err)
		}
	}
}

func TestD3WholeHostPoolPinnedAcrossTopologyChange(t *testing.T) {
	for _, change := range []string{"addition", "retirement"} {
		t.Run(change, func(t *testing.T) {
			f := d3NewFixture(t)
			c := d3Client(t, f, nil)
			old := d3Warm(t, c)
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			f.setHook(func(ctx context.Context, q d3Question, m *dnsmessage.Message) error {
				if q.name == "alias."+d3Domain {
					m.Answers = []dnsmessage.Resource{d3RR(q.name, &dnsmessage.CNAMEResource{CNAME: d3Name("terminal.external.example")})}
					if q.kind == dnsmessage.TypeA {
						once.Do(func() { close(entered) })
						select {
						case <-release:
						case <-ctx.Done():
							return ctx.Err()
						}
					}
				}
				return nil
			})
			done := make(chan struct{})
			var result dns.HostResult
			var err error
			go func() { result, err = c.LookupHost(context.Background(), "alias."+d3Domain); close(done) }()
			d3Await(t, entered, "first host alias")
			f.advance(time.Second)
			if change == "addition" {
				f.setMembers(d3One, d3Two)
			} else {
				f.setMembers(d3Two)
			}
			d3Warm(t, c)
			close(release)
			d3Await(t, done, "whole host completion")
			if change == "addition" {
				if err != nil || result.Generation != old.Generation || len(result.Answers) != 4 {
					t.Fatalf("host lost pinned plan: %+v %v", result, err)
				}
				for _, a := range result.Answers {
					if a.Server != d3One || a.Generation != old.Generation {
						t.Fatalf("host switched pool: %+v", a)
					}
				}
			} else if !errors.Is(err, ErrTopologyChanged) || len(result.Addresses) != 0 {
				t.Fatalf("retired family/alias accepted: %+v %v", result, err)
			}
			for _, q := range f.trace() {
				if !q.control() && q.server != d3One {
					t.Fatalf("host replayed against new pool: %+v", q)
				}
			}
		})
	}
}

func TestD3FailureRefreshSpacingAndStale(t *testing.T) {
	f := d3NewFixture(t)
	c := d3Client(t, f, nil)
	initial := d3Warm(t, c)
	f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
		if q.name == "broken.external.example" {
			m.RCode = dnsmessage.RCodeServerFailure
		}
		return nil
	})
	if _, err := c.Query(context.Background(), "broken.external.example", dnsmessage.TypeA); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if !c.Snapshot().Topology.NextRefresh.Equal(f.clock()) {
		t.Fatal("data failure did not request renewal")
	}
	before := f.count(d3Domain, dnsmessage.TypeNS)
	_, _ = c.Query(context.Background(), "spacing.external.example", dnsmessage.TypeA)
	if f.count(d3Domain, dnsmessage.TypeNS) != before {
		t.Fatal("failure bypassed minimum spacing")
	}
	f.advance(time.Second)
	f.mu.Lock()
	f.bad = true
	f.mu.Unlock()
	// Failed renewal still reports valid stale eligibility and cannot renew its timestamps.
	_, _ = c.Query(context.Background(), "stale.external.example", dnsmessage.TypeA)
	top := c.Snapshot().Topology
	if top.LastError == nil || !top.LastSuccess.Equal(initial.LastSuccess) || !top.Servers[0].QualifiedAt.Equal(initial.Servers[0].QualifiedAt) || top.NextRetry.Before(f.clock().Add(time.Second)) {
		t.Fatalf("failed renewal extended qualification: %+v", top)
	}
	f.advance(time.Minute)
	r, err := c.Query(context.Background(), "expired.external.example", dnsmessage.TypeA)
	if !errors.Is(err, ErrUnavailable) || r.Message != nil || f.count("expired.external.example", dnsmessage.TypeA) != 0 || c.Snapshot().Topology.Qualified != 0 {
		t.Fatalf("expired stale fallback: %+v %v", r, err)
	}
}

func TestD3SingleAdmissionColdAndNestedFamilies(t *testing.T) {
	f := d3NewFixture(t)
	c := d3Client(t, f, func(o *Options) { o.DNS.MaxOperations = 1 })
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.setHook(func(ctx context.Context, q d3Question, _ *dnsmessage.Message) error {
		if q.server == d3Bootstrap && q.kind == dnsmessage.TypeNS {
			once.Do(func() { close(entered) })
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	done := make(chan struct{})
	var host dns.HostResult
	var hostErr error
	go func() { host, hostErr = c.LookupHost(context.Background(), "admission.external.example"); close(done) }()
	d3Await(t, entered, "admitted cold lookup")
	before := f.dials.Load()
	if _, err := c.Refresh(context.Background()); !errors.Is(err, ErrCapacity) {
		t.Fatalf("cold explicit refresh admission: %v", err)
	}
	if _, err := c.Query(context.Background(), "excess.external.example", dnsmessage.TypeA); !errors.Is(err, ErrCapacity) {
		t.Fatalf("cold data admission: %v", err)
	}
	if f.dials.Load() != before || c.Snapshot().ActiveOperations != 1 {
		t.Fatal("rejected work registered nested waiters")
	}
	close(release)
	d3Await(t, done, "nested host families")
	if hostErr != nil || len(host.Addresses) != 1 || len(host.Answers) != 2 {
		t.Fatalf("nested queries reacquired public slot: %+v %v", host, hostErr)
	}
}

func TestD3CommonAttemptBudgetReservesControl(t *testing.T) {
	for _, limit := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			f := d3NewFixture(t)
			f.setMembers(d3One, d3Two, d3Three)
			c := d3Client(t, f, func(o *Options) {
				o.DNS.MaxAttempts = limit
				o.DNS.ConcurrentServers = 3
				o.ConcurrentProbes = 3
				o.DNS.MaxOperations = 8
			})
			d3Warm(t, c)
			d3Eventually(t, func() bool { return f.active.Load() == 0 }, "initial owned connections")
			f.peak.Store(0)
			release := make(chan struct{})
			defer close(release)
			f.setHook(func(ctx context.Context, q d3Question, _ *dnsmessage.Message) error {
				if !q.control() {
					select {
					case <-release:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := []<-chan d3QueryOutcome{}
			for range 3 {
				calls = append(calls, d3QueryAsync(ctx, c, "budget.external.example"))
			}
			want := max(1, limit-1)
			d3Eventually(t, func() bool { return int(f.active.Load()) == want }, "bounded occupied data budget")
			if c.Snapshot().ActiveAttempts > limit || int(f.peak.Load()) > limit {
				t.Fatalf("data exceeded shared budget: %+v owned peak=%d", c.Snapshot(), f.peak.Load())
			}
			f.advance(time.Second)
			before := f.count(d3Domain, dnsmessage.TypeNS)
			refreshDone := make(chan struct{})
			var refreshErr error
			go func() { _, refreshErr = c.Refresh(context.Background()); close(refreshDone) }()
			if limit == 1 {
				// With one slot, control waits behind the active attempt, not a second socket.
				cancel()
			}
			d3Await(t, refreshDone, "reserved control while data occupied")
			if refreshErr != nil || f.count(d3Domain, dnsmessage.TypeNS) != before+1 {
				t.Fatalf("control starved: %v", refreshErr)
			}
			if int(f.peak.Load()) > limit || c.Snapshot().ActiveAttempts > limit {
				t.Fatalf("control multiplied bound: owned peak=%d snapshot=%+v", f.peak.Load(), c.Snapshot())
			}
			cancel()
			for _, done := range calls {
				out := d3Receive(t, done)
				if !errors.Is(out.err, context.Canceled) {
					t.Fatalf("cancel budgeted work: %v", out.err)
				}
			}
			d3Eventually(t, func() bool { return f.active.Load() == 0 && c.Snapshot().ActiveAttempts == 0 }, "shared attempt drain")
		})
	}
}

func TestD3CallerCancellationAndSharedProducer(t *testing.T) {
	for _, last := range []bool{false, true} {
		t.Run(fmt.Sprintf("last=%v", last), func(t *testing.T) {
			f := d3NewFixture(t)
			c := d3Client(t, f, nil)
			entered, release, cancelled := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var once, cancelOnce sync.Once
			f.setHook(func(ctx context.Context, q d3Question, _ *dnsmessage.Message) error {
				if q.server == d3Bootstrap && q.kind == dnsmessage.TypeNS {
					once.Do(func() { close(entered) })
					select {
					case <-release:
					case <-ctx.Done():
						cancelOnce.Do(func() { close(cancelled) })
						return ctx.Err()
					}
				}
				return nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			first := d3QueryAsync(ctx, c, "cancel.external.example")
			d3Await(t, entered, "shared producer")
			var second <-chan d3QueryOutcome
			if !last {
				second = d3QueryAsync(context.Background(), c, "survivor.external.example")
				d3Eventually(t, func() bool {
					snap := c.topology.Snapshot()
					return snap.ActiveOperations == 2 && snap.FlightWaiters == 2
				}, "surviving refresh waiter")
			}
			cancel()
			out := d3Receive(t, first)
			if !errors.Is(out.err, context.Canceled) || out.result.Message != nil {
				t.Fatalf("caller cancellation: %+v", out)
			}
			if last {
				d3Await(t, cancelled, "last-waiter producer cancellation")
			} else {
				select {
				case <-cancelled:
					t.Fatal("one caller cancelled shared producer")
				default:
				}
				close(release)
				if out := d3Receive(t, second); out.err != nil {
					t.Fatal(out.err)
				}
			}
			d3Eventually(t, func() bool { return c.Snapshot().ActiveOperations == 0 && c.Snapshot().ActiveAttempts == 0 }, "caller/shared drain")
		})
	}
}

func TestD3CloseCancelsJoinsDataAndControl(t *testing.T) {
	f := d3NewFixture(t)
	c := d3Client(t, f, nil)
	d3Warm(t, c)
	dataEntered, controlEntered := make(chan struct{}), make(chan struct{})
	var dataOnce, controlOnce sync.Once
	f.setHook(func(ctx context.Context, q d3Question, _ *dnsmessage.Message) error {
		if !q.control() {
			dataOnce.Do(func() { close(dataEntered) })
			<-ctx.Done()
			return ctx.Err()
		}
		if q.server == d3Bootstrap && q.kind == dnsmessage.TypeNS {
			controlOnce.Do(func() { close(controlEntered) })
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})
	data := d3QueryAsync(context.Background(), c, "close.external.example")
	d3Await(t, dataEntered, "owned data")
	f.advance(time.Second)
	controlDone := make(chan struct{})
	var controlErr error
	go func() { _, controlErr = c.Refresh(context.Background()); close(controlDone) }()
	d3Await(t, controlEntered, "owned control")
	ctx, cancel := context.WithTimeout(context.Background(), d3Wait)
	defer cancel()
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	dataOut := d3Receive(t, data)
	d3Await(t, controlDone, "control caller drain")
	if !errors.Is(dataOut.err, ErrClosed) || !errors.Is(controlErr, ErrClosed) {
		t.Fatalf("close errors data=%v control=%v", dataOut.err, controlErr)
	}
	s := c.Snapshot()
	if !s.Closed || s.ActiveOperations != 0 || s.ActiveAttempts != 0 || f.active.Load() != 0 {
		t.Fatalf("Close did not join owned work: %+v active=%d", s, f.active.Load())
	}
	if _, err := c.Query(context.Background(), "after.external.example", dnsmessage.TypeA); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	// Closing an owner must not invalidate its borrowed dialer or hook.
	f.setHook(nil)
	other := d3Client(t, f, nil)
	if _, err := other.Query(context.Background(), "borrowed.external.example", dnsmessage.TypeA); err != nil {
		t.Fatalf("borrowed dependency destroyed: %v", err)
	}
}

func TestD3IncompleteCleanupRetry(t *testing.T) {
	f := d3NewFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	c := d3Client(t, f, func(o *Options) {
		o.DNS.Observe = func(e dns.Event) {
			if e.Stage == "attempt" && e.Server == d3One {
				once.Do(func() { close(entered) })
				<-release
			}
		}
	})
	d3Warm(t, c)
	out := d3QueryAsync(context.Background(), c, "cleanup.external.example")
	d3Await(t, entered, "borrowed hook obstructing drain")
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	err := c.Close(expired)
	if !errors.Is(err, ErrCleanupIncomplete) || !errors.Is(err, context.Canceled) || !c.Snapshot().Closed {
		t.Fatalf("incomplete cleanup reason=%v", err)
	}
	close(release)
	_ = d3Receive(t, out)
	if err := c.Close(context.Background()); err != nil {
		t.Fatalf("cleanup retry: %v", err)
	}
	if c.Snapshot().ActiveOperations != 0 || c.Snapshot().ActiveAttempts != 0 || f.active.Load() != 0 {
		t.Fatal("retry failed to drain")
	}
}

func TestD3RetainedReplySurvivesSelectedPoolReplacement(t *testing.T) {
	f := d3NewFixture(t)
	// The lower numeric endpoint becomes preferred, without withdrawing the old one.
	f.setMembers(d3Two)
	c := d3Client(t, f, func(o *Options) { o.DNS.MaxServers = 1 })
	old := d3Warm(t, c)
	pinned, err := c.topology.Ensure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.setHook(func(ctx context.Context, q d3Question, _ *dnsmessage.Message) error {
		if q.name == "retained-plan.external.example" {
			once.Do(func() { close(entered) })
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	done := d3QueryAsync(context.Background(), c, "retained-plan.external.example")
	d3Await(t, entered, "reply in retained selected pool")
	f.advance(time.Second)
	f.setMembers(d3One, d3Two)
	fresh := d3Warm(t, c)
	if len(fresh.Servers) != 1 || fresh.Servers[0].Address != d3One {
		t.Fatalf("preferred replacement was not selected: %+v", fresh)
	}
	newReply, err := c.Query(context.Background(), "new-plan.external.example", dnsmessage.TypeA)
	if err != nil || len(newReply.Answers) != 1 || newReply.Answers[0].Server != d3One {
		t.Fatalf("new pool not synchronized: %+v %v", newReply, err)
	}
	if err := c.topology.Validate(pinned); err != nil {
		t.Fatalf("fixture unexpectedly retired eligible old topology token: %v", err)
	}
	close(release)
	out := d3Receive(t, done)
	if out.err != nil || out.result.Message == nil || out.result.Generation != old.Generation ||
		len(out.result.Answers) != 1 || out.result.Answers[0].Server != d3Two || out.result.Answers[0].Generation != old.Generation {
		t.Fatalf("retained eligible endpoint rejected after selected pool replacement: result=%+v err=%v", out.result, out.err)
	}
	if f.count("retained-plan.external.example", dnsmessage.TypeA) != 1 {
		t.Fatal("retained lookup was transparently replayed")
	}
}

func TestD3UnselectedReselectedEndpointPreservesHealth(t *testing.T) {
	f := d3NewFixture(t)
	f.setMembers(d3Two)
	c := d3Client(t, f, func(o *Options) { o.DNS.MaxServers = 1 })
	old := d3Warm(t, c)
	f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
		if q.name == "health-failure.external.example" {
			m.RCode = dnsmessage.RCodeServerFailure
		}
		return nil
	})
	if _, err := c.Query(context.Background(), "health-failure.external.example", dnsmessage.TypeA); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	state := c.Snapshot().Data.Servers
	if len(state) != 1 || state[0].Server != d3Two || state[0].Failures != 1 || state[0].NextAttempt.IsZero() {
		t.Fatalf("missing initial health evidence: %+v", state)
	}
	f.advance(time.Second)
	f.setMembers(d3One, d3Two)
	d3Warm(t, c)
	if _, err := c.Query(context.Background(), "health-preferred.external.example", dnsmessage.TypeA); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Second)
	f.setMembers(d3Two)
	reselected := d3Warm(t, c)
	if reselected.Servers[0].Token != old.Servers[0].Token {
		t.Fatal("selection-only change retired old endpoint token")
	}
	f.setHook(func(ctx context.Context, q d3Question, _ *dnsmessage.Message) error {
		if q.name == "health-reselected.external.example" {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := d3QueryAsync(ctx, c, "health-reselected.external.example")
	// If backoff is still active the query can finish without a socket. Otherwise
	// the gated attempt exposes the same state before fresh health is recorded.
	d3Eventually(t, func() bool {
		s := c.Snapshot().Data.Servers
		return len(s) == 1 && s[0].Server == d3Two && s[0].Failures == state[0].Failures &&
			s[0].NextAttempt.Equal(state[0].NextAttempt)
	}, "retained health after unselection/reselection")
	cancel()
	out := d3Receive(t, done)
	if !errors.Is(out.err, context.Canceled) && !errors.Is(out.err, ErrUnavailable) {
		t.Fatalf("gated/backoff completion: %v", out.err)
	}
}

func TestD3SamePacketExternalAliasRequiresRecursiveCapability(t *testing.T) {
	for _, lookup := range []string{"host", "srv", "typed-cname"} {
		for _, ra := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/ra=%v", lookup, ra), func(t *testing.T) {
				f := d3NewFixture(t)
				c := d3Client(t, f, nil)
				d3Warm(t, c)
				name, terminal := "alias."+d3Domain, "terminal.external.example"
				if lookup == "srv" {
					name = "_alias._tcp." + d3Domain
					terminal = "_terminal._tcp.external.example"
				}
				f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
					if q.name != name {
						return nil
					}
					m.Authoritative, m.RecursionAvailable = true, ra
					m.Authorities = nil
					m.Answers = []dnsmessage.Resource{d3RR(q.name, &dnsmessage.CNAMEResource{CNAME: d3Name(terminal)})}
					var body dnsmessage.ResourceBody = &dnsmessage.AResource{A: [4]byte{198, 51, 100, 9}}
					if q.kind == dnsmessage.TypeAAAA {
						body = &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::9").As16()}
					}
					if q.kind == dnsmessage.TypeSRV {
						body = &dnsmessage.SRVResource{Target: d3Name("service.external.example"), Port: 8443, Priority: 7, Weight: 19}
					}
					m.Answers = append(m.Answers, d3RR(terminal, body))
					return nil
				})
				var err error
				switch lookup {
				case "host":
					var r dns.HostResult
					r, err = c.LookupHost(context.Background(), name)
					if !ra {
						if !errors.Is(err, ErrUnavailable) || len(r.Addresses) != 0 || r.Canonical != "" || len(r.Answers) != 0 {
							t.Fatalf("nonrecursive in-AD alias published external same-packet host data: result=%+v err=%v", r, err)
						}
					} else if err != nil || len(r.Addresses) != 2 || r.Canonical != terminal+"." || len(r.Answers) != 2 {
						t.Fatalf("recursive same-packet host reuse lost completeness: result=%+v err=%v", r, err)
					}
				case "srv":
					var r dns.SRVResult
					r, err = c.LookupSRV(context.Background(), name)
					if !ra {
						if !errors.Is(err, ErrUnavailable) || len(r.Records) != 0 || r.Canonical != "" || len(r.Answers) != 0 {
							t.Fatalf("nonrecursive in-AD alias published external same-packet SRV data: result=%+v err=%v", r, err)
						}
					} else if err != nil || len(r.Records) != 1 || r.Canonical != terminal+"." ||
						*r.Records[0] != (net.SRV{Target: "service.external.example.", Port: 8443, Priority: 7, Weight: 19}) {
						t.Fatalf("recursive same-packet SRV reuse lost wire properties: result=%+v err=%v", r, err)
					}
				case "typed-cname":
					r, queryErr := c.Query(context.Background(), name, dnsmessage.TypeCNAME)
					err = queryErr
					if err != nil || r.Message == nil || len(r.Message.Answers) != 2 {
						t.Fatalf("typed in-AD CNAME routing result rejected: result=%+v err=%v", r, err)
					}
				}
				for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeSRV, dnsmessage.TypeCNAME} {
					if f.count(terminal, kind) != 0 {
						t.Fatalf("same-packet alias issued redundant terminal question type=%v", kind)
					}
				}
				if f.count("service.external.example", dnsmessage.TypeA) != 0 || f.count("service.external.example", dnsmessage.TypeAAAA) != 0 {
					t.Fatal("SRV reuse unexpectedly resolved advertised target")
				}
			})
		}
	}
}

func TestD3SamePacketExternalAliasNegativeRequiresRecursiveCapability(t *testing.T) {
	for _, lookup := range []string{"query", "host"} {
		for _, ra := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/ra=%v", lookup, ra), func(t *testing.T) {
				f := d3NewFixture(t)
				c := d3Client(t, f, nil)
				d3Warm(t, c)
				name, terminal := "negative-alias."+d3Domain, "absent.external.example"
				f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
					if q.name == name {
						m.Authoritative, m.RecursionAvailable, m.RCode = true, ra, dnsmessage.RCodeNameError
						m.Answers = []dnsmessage.Resource{d3RR(q.name, &dnsmessage.CNAMEResource{CNAME: d3Name(terminal)})}
						m.Authorities = []dnsmessage.Resource{d3SOA("external.example")}
					}
					return nil
				})
				var err error
				switch lookup {
				case "query":
					var r dns.Result
					r, err = c.Query(context.Background(), name, dnsmessage.TypeA)
					if r.Message != nil || len(r.Answers) != 0 {
						t.Fatalf("negative Query published payload: %+v", r)
					}
				case "host":
					var r dns.HostResult
					r, err = c.LookupHost(context.Background(), name)
					if len(r.Addresses) != 0 || r.Canonical != "" || len(r.Answers) != 0 {
						t.Fatalf("negative host published payload: %+v", r)
					}
				}
				if !ra {
					if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrNoData) {
						t.Fatalf("nonrecursive in-AD alias accepted external same-packet negative proof: %v", err)
					}
				} else if !errors.Is(err, ErrNotFound) || errors.Is(err, ErrUnavailable) {
					t.Fatalf("recursive external same-packet negative proof rejected: %v", err)
				}
				if f.count(terminal, dnsmessage.TypeA) != 0 || f.count(terminal, dnsmessage.TypeAAAA) != 0 {
					t.Fatal("negative alias transparently queried terminal")
				}
				health := c.Snapshot().Data.Servers
				if len(health) != 1 || !ra && health[0].Failures != 1 || ra && health[0].Failures != 0 {
					t.Fatalf("negative terminal recursion health attribution: %+v", health)
				}
			})
		}
	}
}

func TestD3QualifiedProbeIsStrictlyNonAuthoritative(t *testing.T) {
	for _, mode := range []string{"authoritative", "no-ra", "refused", "irrelevant-negative"} {
		t.Run(mode, func(t *testing.T) {
			f := d3NewFixture(t)
			f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
				if strings.HasSuffix(q.name, "."+d3Probe) {
					switch mode {
					case "authoritative":
						m.Authoritative = true
					case "no-ra":
						m.RecursionAvailable = false
					case "refused":
						m.RCode = dnsmessage.RCodeRefused
					case "irrelevant-negative":
						m.Answers = nil
						m.Authorities = []dnsmessage.Resource{d3SOA("unrelated.example")}
					}
				}
				return nil
			})
			c := d3Client(t, f, nil)
			result, err := c.Query(context.Background(), "unqualified.external.example", dnsmessage.TypeA)
			if !errors.Is(err, ErrUnavailable) || result.Message != nil ||
				f.count("unqualified.external.example", dnsmessage.TypeA) != 0 || c.Snapshot().Topology.Qualified != 0 {
				t.Fatalf("unqualified data result=%+v err=%v", result, err)
			}
		})
	}
}

func TestD3QueryNegativeProofRequiresWholePinnedPool(t *testing.T) {
	for _, mode := range []string{"nx", "nodata", "conflicting", "positive-wins", "incomplete"} {
		t.Run(mode, func(t *testing.T) {
			f := d3NewFixture(t)
			f.setMembers(d3One, d3Two)
			c := d3Client(t, f, func(o *Options) { o.DNS.ConcurrentServers = 1 })
			d3Warm(t, c)
			f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
				if q.control() {
					return nil
				}
				code := dnsmessage.RCodeNameError
				if mode == "nodata" || mode == "conflicting" && q.server == d3Two {
					code = dnsmessage.RCodeSuccess
				}
				if mode == "positive-wins" && q.server == d3Two {
					return nil
				}
				d3Negative(m, q.name, code)
				if mode == "incomplete" && q.server == d3Two {
					m.RCode = dnsmessage.RCodeServerFailure
				}
				return nil
			})
			result, err := c.Query(context.Background(), "proof.external.example", dnsmessage.TypeA)
			switch mode {
			case "nx":
				if !errors.Is(err, ErrNotFound) {
					t.Fatal(err)
				}
			case "nodata":
				if !errors.Is(err, ErrNoData) {
					t.Fatal(err)
				}
			case "conflicting":
				if !errors.Is(err, ErrInconsistent) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrNoData) {
					t.Fatal(err)
				}
			case "positive-wins":
				if err != nil || result.Message == nil || result.Answers[0].Server != d3Two {
					t.Fatalf("positive lost to provisional absence: %+v %v", result, err)
				}
			case "incomplete":
				if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrNoData) {
					t.Fatal(err)
				}
			}
			if err != nil && (result.Message != nil || len(result.Answers) != 0) {
				t.Fatal("negative/failure published payload")
			}
			if f.count("proof.external.example", dnsmessage.TypeA) != 2 {
				t.Fatal("negative plan was not fully attempted")
			}
			if mode == "nx" || mode == "nodata" {
				for _, server := range c.Snapshot().Data.Servers {
					if server.Failures != 0 || !server.NextAttempt.IsZero() {
						t.Fatalf("proven absence penalized endpoint: %+v", server)
					}
				}
			}
		})
	}
}

func TestD3FinalFacadePublicationRechecksContributor(t *testing.T) {
	for _, negative := range []bool{false, true} {
		t.Run(fmt.Sprintf("negative=%v", negative), func(t *testing.T) {
			f := d3NewFixture(t)
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			var armed atomic.Bool
			c := d3Client(t, f, func(o *Options) {
				o.DNS.Observe = func(e dns.Event) {
					// Core publication precedes this hook; facade publication must still
					// reject withdrawal during the return boundary.
					if armed.Load() && e.Stage == "query" && e.Kind == dnsmessage.TypeA {
						once.Do(func() { close(entered) })
						<-release
					}
				}
			})
			d3Warm(t, c)
			armed.Store(true)
			f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
				if !q.control() && negative {
					d3Negative(m, q.name, dnsmessage.RCodeNameError)
				}
				return nil
			})
			done := d3QueryAsync(context.Background(), c, "final.external.example")
			d3Await(t, entered, "post-core-publication hook")
			armed.Store(false)
			f.advance(time.Second)
			f.setMembers(d3Two)
			d3Warm(t, c)
			close(release)
			out := d3Receive(t, done)
			if !errors.Is(out.err, ErrTopologyChanged) || errors.Is(out.err, ErrNotFound) || out.result.Message != nil {
				t.Fatalf("facade return gap accepted retired contributor: %+v %v", out.result, out.err)
			}
			if f.count("final.external.example", dnsmessage.TypeA) != 1 {
				t.Fatal("facade transparently replayed late publication")
			}
		})
	}
}

func TestD3FailedRenewalReturnsStaleIssuesWithoutExtendingEvidence(t *testing.T) {
	f := d3NewFixture(t)
	c := d3Client(t, f, nil)
	initial := d3Warm(t, c)
	f.advance(10 * time.Second)
	f.mu.Lock()
	f.bad = true
	f.mu.Unlock()
	result, err := c.LookupHost(context.Background(), "retained.external.example")
	if err != nil || len(result.Addresses) != 1 || len(result.Issues) == 0 {
		t.Fatalf("valid stale lookup hid renewal cause or lost completeness: %+v %v", result, err)
	}
	top := c.Snapshot().Topology
	if top.LastError == nil || !top.LastSuccess.Equal(initial.LastSuccess) ||
		!top.Servers[0].QualifiedAt.Equal(initial.Servers[0].QualifiedAt) ||
		!top.Servers[0].MembershipAt.Equal(initial.Servers[0].MembershipAt) ||
		!top.Servers[0].AddressAt.Equal(initial.Servers[0].AddressAt) ||
		!top.Servers[0].Expires.Equal(initial.Servers[0].Expires) {
		t.Fatalf("failure renewed successful evidence: old=%+v new=%+v", initial, top)
	}
	result.Issues[0].Stage = "caller-mutated"
	snapshot := c.Snapshot()
	snapshot.Topology.Issues[0].Stage = "caller-mutated"
	if c.Snapshot().Topology.Issues[0].Stage == "caller-mutated" {
		t.Fatal("issue slices aliased owner")
	}
	before := f.count(d3Domain, dnsmessage.TypeNS)
	for range 3 {
		if _, err := c.LookupSRV(context.Background(), "_stale._tcp.external.example"); err != nil {
			t.Fatal(err)
		}
	}
	if f.count(d3Domain, dnsmessage.TypeNS) != before {
		t.Fatal("failed renewal bypassed minimum spacing")
	}
}

func TestD3ZeroTTLIsStillMinimumSpaced(t *testing.T) {
	f := d3NewFixture(t)
	f.mu.Lock()
	f.ttl = 0
	f.mu.Unlock()
	c := d3Client(t, f, nil)
	top := d3Warm(t, c)
	if !top.NextRefresh.Equal(f.clock().Add(time.Second)) || !top.NextRetry.Equal(top.NextRefresh) {
		t.Fatalf("zero TTL ignored minimum spacing: %+v", top)
	}
	before := f.count(d3Domain, dnsmessage.TypeNS)
	for range 4 {
		if _, err := c.Query(context.Background(), "zero.external.example", dnsmessage.TypeA); err != nil {
			t.Fatal(err)
		}
	}
	if f.count(d3Domain, dnsmessage.TypeNS) != before || f.count("zero.external.example", dnsmessage.TypeA) != 4 {
		t.Fatal("zero TTL caused refresh storm or data answer reuse")
	}
	f.advance(time.Second)
	if _, err := c.Query(context.Background(), "zero.external.example", dnsmessage.TypeA); err != nil {
		t.Fatal(err)
	}
	if f.count(d3Domain, dnsmessage.TypeNS) != before+1 {
		t.Fatal("due zero-TTL topology did not renew")
	}
}

func TestD3UDPTruncationUsesSameQualifiedTCPAttempt(t *testing.T) {
	f := d3NewFixture(t)
	c := d3Client(t, f, func(o *Options) { o.DNS.MaxAttempts = 1 })
	d3Warm(t, c)
	f.setHook(func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
		if q.name == "tcp.external.example" && q.network == "udp" {
			m.Truncated = true
			m.Answers = nil
		}
		return nil
	})
	result, err := c.Query(context.Background(), "tcp.external.example", dnsmessage.TypeA)
	if err != nil || result.Message == nil || result.Message.Truncated {
		t.Fatalf("TCP retry=%+v %v", result, err)
	}
	var trace []d3Question
	for _, q := range f.trace() {
		if q.name == "tcp.external.example" {
			trace = append(trace, q)
		}
	}
	if len(trace) != 2 || trace[0].network != "udp" || trace[1].network != "tcp" ||
		trace[0].server != d3One || trace[1].server != d3One || f.peak.Load() > 1 {
		t.Fatalf("retry switched endpoint or multiplied budget: %+v peak=%d", trace, f.peak.Load())
	}
}

func TestD3TopologyLimitsRemainExplicit(t *testing.T) {
	t.Run("raw-candidate-overflow", func(t *testing.T) {
		f := d3NewFixture(t)
		f.setMembers(d3One, d3Two)
		c := d3Client(t, f, func(o *Options) { o.MaxCandidates = 1 })
		result, err := c.Query(context.Background(), "capacity.external.example", dnsmessage.TypeA)
		if !errors.Is(err, ErrCapacity) || result.Message != nil || f.count("capacity.external.example", dnsmessage.TypeA) != 0 {
			t.Fatalf("oversized discovery silently truncated: %+v %v", result, err)
		}
	})
	t.Run("selected-subset-is-not-whole-domain", func(t *testing.T) {
		f := d3NewFixture(t)
		f.setMembers(d3One, d3Two, d3Three)
		c := d3Client(t, f, func(o *Options) { o.DNS.MaxServers = 1 })
		top, err := c.Refresh(context.Background())
		if err != nil || top.Candidates != 3 || top.Qualified != 1 || top.Unverified != 2 || len(top.Issues) == 0 {
			t.Fatalf("selected subset evidence=%+v %v", top, err)
		}
		if _, err := c.Query(context.Background(), "selected.external.example", dnsmessage.TypeA); err != nil {
			t.Fatal(err)
		}
		for _, q := range f.trace() {
			if !q.control() && q.server != top.Servers[0].Address {
				t.Fatalf("data used unqualified selection: %+v", q)
			}
		}
	})
}

func TestD3OuterAdmissionReservesExplicitRefresh(t *testing.T) {
	for _, limit := range []int{1, 2, 4} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			f := d3NewFixture(t)
			c := d3Client(t, f, func(o *Options) { o.DNS.MaxOperations = limit })
			d3Warm(t, c)
			controlEntered := make(chan struct{})
			var once sync.Once
			f.setHook(func(ctx context.Context, q d3Question, _ *dnsmessage.Message) error {
				if !q.control() {
					<-ctx.Done()
					return ctx.Err()
				}

				if q.server == d3Bootstrap && q.kind == dnsmessage.TypeNS {
					once.Do(func() { close(controlEntered) })
					<-ctx.Done()
					return ctx.Err()
				}
				return nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			dataSlots := max(1, limit-1)
			var calls []<-chan d3QueryOutcome
			for range dataSlots {
				calls = append(calls, d3QueryAsync(ctx, c, "outer.external.example"))
			}
			d3Eventually(t, func() bool { return c.Snapshot().ActiveOperations == dataSlots }, "occupied outer data slots")
			if _, err := c.Query(context.Background(), "excess.external.example", dnsmessage.TypeA); !errors.Is(err, ErrCapacity) {
				t.Fatalf("data consumed reserved outer admission: %v", err)
			}
			f.advance(time.Second)
			switch {
			case limit != 1:
				d3CheckReservedRefresh(ctx, t, cancel, c, controlEntered, limit)
			default:
				if _, err := c.Refresh(context.Background()); !errors.Is(err, ErrCapacity) {
					t.Fatalf("single-slot owner did not serialize: %v", err)
				}
			}
			cancel()
			for _, done := range calls {
				if out := d3Receive(t, done); !errors.Is(out.err, context.Canceled) {
					t.Fatal(out.err)
				}
			}
			if c.Snapshot().ActiveOperations != 0 {
				t.Fatal("outer slots leaked after cancellation")
			}
		})
	}
}

func d3CheckReservedRefresh(
	ctx context.Context,
	t *testing.T,
	cancel context.CancelFunc,
	c *Client,
	controlEntered <-chan struct{},
	limit int,
) {
	t.Helper()
	done := make(chan struct{})
	var refreshErr error
	go func() { _, refreshErr = c.Refresh(ctx); close(done) }()
	d3Await(t, controlEntered, "reserved outer Refresh")
	if c.Snapshot().ActiveOperations != limit {
		t.Fatalf("outer operation bound: %+v", c.Snapshot())
	}
	if _, err := c.Refresh(context.Background()); !errors.Is(err, ErrCapacity) {
		t.Fatalf("excess control admitted: %v", err)
	}
	cancel()
	d3Await(t, done, "reserved Refresh drain")
	if !errors.Is(refreshErr, context.Canceled) {
		t.Fatal(refreshErr)
	}
}

func TestD3OneOuterDeadlineCoversPreparationAndBothFamilies(t *testing.T) {
	t.Run("cold-preparation", func(t *testing.T) {
		f := d3NewFixture(t)
		c := d3Client(t, f, func(o *Options) {
			o.DNS.Timeout = 60 * time.Millisecond
			o.RefreshTimeout = o.DNS.Timeout
		})
		f.setHook(func(ctx context.Context, q d3Question, _ *dnsmessage.Message) error {
			if q.server == d3Bootstrap && q.kind == dnsmessage.TypeNS {
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		})
		r, err := c.Query(context.Background(), "deadline.external.example", dnsmessage.TypeA)
		if !errors.Is(err, context.DeadlineExceeded) || r.Message != nil || f.count("deadline.external.example", dnsmessage.TypeA) != 0 {
			t.Fatalf("cold preparation escaped total lookup budget: %+v %v", r, err)
		}
		d3Eventually(t, func() bool {
			return c.Snapshot().ActiveOperations == 0 && c.Snapshot().ActiveAttempts == 0 && f.active.Load() == 0
		}, "expired preparation drain")
	})
	t.Run("host-families", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := d3NewFixture(t)
			c := d3Client(t, f, nil)
			d3Warm(t, c)
			var mu sync.Mutex
			var deadlines []time.Time
			f.setHook(func(ctx context.Context, q d3Question, _ *dnsmessage.Message) error {
				if !q.control() {
					deadline, ok := ctx.Deadline()
					if !ok {
						t.Error("data attempt has no deadline")
					}
					mu.Lock()
					deadlines = append(deadlines, deadline)
					mu.Unlock()
					if q.kind == dnsmessage.TypeAAAA {
						<-ctx.Done()
						return ctx.Err()
					}
				}
				return nil
			})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
			defer cancel()
			want, _ := ctx.Deadline()
			r, err := c.LookupHost(ctx, "deadline.external.example")
			if !errors.Is(err, context.DeadlineExceeded) || len(r.Addresses) != 0 {
				t.Fatalf("partial host escaped deadline: %+v %v", r, err)
			}
			mu.Lock()
			got := append([]time.Time(nil), deadlines...)
			mu.Unlock()
			if len(got) != 2 || !got[0].Equal(want) || !got[1].Equal(want) {
				t.Fatalf("family budgets reset: deadlines=%v outer=%v", got, want)
			}
			d3Eventually(t, func() bool {
				return c.Snapshot().ActiveOperations == 0 && c.Snapshot().ActiveAttempts == 0 && f.active.Load() == 0
			}, "expired family drain")
		})
	})
}
