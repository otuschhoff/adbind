package addns

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

func namespaceFixture(t *testing.T, f *d3Fixture, hook func(context.Context, d3Question, *dnsmessage.Message) error) {
	t.Helper()
	f.setHook(func(ctx context.Context, q d3Question, m *dnsmessage.Message) error {
		if q.server != d3Bootstrap {
			m.Authoritative, m.RecursionAvailable = true, false
		}
		if hook != nil {
			return hook(ctx, q, m)
		}
		return nil
	})
}

func TestQualificationPolicyValidationAndCopy(t *testing.T) {
	for _, test := range []struct {
		policy QualificationPolicy
		zone   string
		valid  bool
	}{
		{"", "", true},
		{"", "probe.example.test", true},
		{QualificationOptimistic, "", true},
		{QualificationNamespaceAndRecursion, "", false},
		{QualificationNamespaceAndRecursion, "probe.example.test", true},
		{QualificationNamespaceOnly, "", true},
		{QualificationNamespaceOnly, "probe.example.test", true},
		{QualificationNamespaceOnly, "bad..example.test", false},
		{QualificationNamespaceOnly, d3Domain, false},
		{"invalid", "probe.example.test", false},
	} {
		t.Run(string(test.policy)+"/"+test.zone, func(t *testing.T) {
			f := d3NewFixture(t)
			options := f.options()
			options.QualificationPolicy, options.RecursionProbeZone = test.policy, test.zone
			client, err := New(options)
			switch {
			case !test.valid && (client != nil || !errors.Is(err, ErrInvalidOptions)):
				t.Fatal("invalid configuration accepted", client, err)
			case test.valid:
				if err != nil {
					t.Fatal(err)
				}
				expected := client.options.QualificationPolicy
				if test.policy == "" && expected != QualificationOptimistic {
					t.Fatalf("empty QualificationPolicy defaulted to %q, want %q", expected, QualificationOptimistic)
				}
				options.QualificationPolicy = "changed"
				if client.options.QualificationPolicy != expected {
					t.Fatal("client retained mutable caller policy")
				}
				if err := client.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if f.dials.Load() != 0 {
				t.Fatal("constructor performed network work")
			}
		})
	}
}

func TestQualificationDefaultIsOptimisticAndNamespaceAndRecursionRequiresProbe(t *testing.T) {
	for _, policy := range []QualificationPolicy{"", QualificationOptimistic, QualificationNamespaceAndRecursion, QualificationNamespaceOnly} {
		t.Run(string(policy), func(t *testing.T) {
			f := d3NewFixture(t)
			namespaceFixture(t, f, nil)
			var mu sync.Mutex
			var events []dns.SummaryEvent
			c := d3Client(t, f, func(options *Options) {
				options.QualificationPolicy = policy
				if policy != QualificationNamespaceAndRecursion {
					options.RecursionProbeZone = ""
				}
				options.DNS.Summary = func(event dns.SummaryEvent) {
					mu.Lock()
					defer mu.Unlock()
					events = append(events, event)
				}
			})
			result, err := c.LookupHost(t.Context(), "MAILGW."+strings.ToUpper(d3Domain)+".")
			if policy == QualificationNamespaceAndRecursion {
				if !errors.Is(err, ErrUnavailable) || len(result.Addresses) != 0 {
					t.Fatal("namespace_and_recursion admitted a nonrecursive candidate", result, err)
				}
			} else if err != nil || len(result.Addresses) != 1 {
				t.Fatal("authoritative domain resolution failed", result, err)
			}
			mu.Lock()
			defer mu.Unlock()
			var qualification, recursion, total int
			for _, event := range events {
				total += event.Attempts
				if event.Purpose == dns.PurposeQualification {
					qualification++
				}
				if event.Purpose == dns.PurposeRecursion {
					recursion++
				}
			}
			wantRecursion := 0
			if policy == QualificationNamespaceAndRecursion {
				wantRecursion = 1
			}
			if qualification != 1 || total != int(f.dials.Load()) || recursion != wantRecursion {
				t.Fatal("untruthful qualification observations", events, f.dials.Load())
			}
			for _, request := range f.trace() {
				if policy != QualificationNamespaceAndRecursion && strings.HasSuffix(request.name, "."+d3Probe) {
					t.Fatal("non-recursion policy issued external probe", request)
				}
			}
		})
	}
}

func TestNamespaceOnlyDomainBoundariesNoExternalDispatch(t *testing.T) {
	f := d3NewFixture(t)
	namespaceFixture(t, f, nil)
	var mu sync.Mutex
	var events []dns.SummaryEvent
	c := d3Client(t, f, func(options *Options) {
		options.QualificationPolicy, options.RecursionProbeZone = QualificationNamespaceOnly, ""
		options.DNS.Summary = func(event dns.SummaryEvent) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, event)
		}
	})
	for _, host := range []string{"evil" + d3Domain, "mailgw." + d3Domain + ".attacker.test", "outside.example.test"} {
		if _, err := c.Query(t.Context(), host, dnsmessage.TypeA); !errors.Is(err, ErrNamespaceScope) {
			t.Fatal("external query was not explicitly rejected", host, err)
		}
		if _, err := c.LookupHost(t.Context(), host); !errors.Is(err, ErrNamespaceScope) {
			t.Fatal("external host was not explicitly rejected", host, err)
		}
		if _, err := c.LookupSRV(t.Context(), host); !errors.Is(err, ErrNamespaceScope) {
			t.Fatal("external service was not explicitly rejected", host, err)
		}
	}
	if f.dials.Load() != 0 || len(events) != 9 {
		t.Fatal("scope rejection bootstrapped or invented work", f.dials.Load(), events)
	}
	for _, event := range events {
		if event.Outcome != dns.SummaryFailed || event.Attempts != 0 || event.ServersQueried != 0 || event.Winner.Server.IsValid() {
			t.Fatal(event)
		}
	}
	for _, host := range []string{d3Domain, "mailgw." + d3Domain, "nested.mailgw." + d3Domain, strings.ToUpper(d3Domain) + "."} {
		if result, err := c.LookupHost(t.Context(), host); err != nil || len(result.Addresses) != 1 {
			t.Fatal("valid in-domain hostname rejected", host, result, err)
		}
	}
}

func TestNamespaceOnlyAliasConfinementIncludingInlineAndRaw(t *testing.T) {
	for _, external := range []bool{false, true} {
		for _, inline := range []bool{false, true} {
			t.Run(strings.Join([]string{map[bool]string{true: "external", false: "internal"}[external], map[bool]string{true: "inline", false: "wire"}[inline]}, "/"), func(t *testing.T) {
				f := d3NewFixture(t)
				origin, target := "alias."+d3Domain, "target."+d3Domain
				if external {
					target = "target.example.test"
				}
				namespaceFixture(t, f, func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
					if q.server == d3Bootstrap || q.name != origin {
						return nil
					}
					m.Answers = []dnsmessage.Resource{d3RR(origin, &dnsmessage.CNAMEResource{CNAME: d3Name(target)})}
					if inline && q.kind == dnsmessage.TypeA {
						m.Answers = append(m.Answers, d3RR(target, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 80}}))
					} else if inline && q.kind == dnsmessage.TypeAAAA {
						m.Authorities = []dnsmessage.Resource{d3SOA(d3Domain)}
					}
					return nil
				})
				c := d3Client(t, f, func(options *Options) {
					options.QualificationPolicy, options.RecursionProbeZone = QualificationNamespaceOnly, ""
				})
				result, err := c.LookupHost(t.Context(), origin)
				if external {
					if !errors.Is(err, ErrNamespaceScope) || len(result.Addresses) != 0 {
						t.Fatal("external alias accepted", result, err)
					}
					checkExternalAliasQueriesRejected(t, c, origin)
				} else if err != nil || len(result.Addresses) != 1 || result.Canonical != target+"." {
					t.Fatal("valid in-domain alias rejected", result, err)
				}
				for _, request := range f.trace() {
					if request.name == target && external {
						t.Fatal("external alias dispatched", request)
					}
				}
			})
		}
	}
}

func checkExternalAliasQueriesRejected(t *testing.T, c *Client, origin string) {
	t.Helper()
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeCNAME} {
		if _, err := c.Query(t.Context(), origin, kind); !errors.Is(err, ErrNamespaceScope) {
			t.Fatalf("%v query bypassed external alias confinement: %v", kind, err)
		}
	}
}

func TestNamespaceOnlyRefreshRetiresEndpointAndKeepsPolicy(t *testing.T) {
	f := d3NewFixture(t)
	namespaceFixture(t, f, nil)
	c := d3Client(t, f, func(options *Options) {
		options.QualificationPolicy, options.RecursionProbeZone = QualificationNamespaceOnly, ""
	})
	d3Warm(t, c)
	old := c.topology.Inventory()
	f.setMembers(d3Two)
	f.advance(2 * time.Second)
	refreshed, err := c.Refresh(t.Context())
	if err != nil || refreshed.Qualified != 1 || refreshed.Servers[0].Address != d3Two || refreshed.Retired != 1 {
		t.Fatal("refresh did not replace namespace-only pool", refreshed, err)
	}
	if err := c.topology.Validate(old); !errors.Is(err, ErrTopologyChanged) {
		t.Fatal("retired endpoint still eligible", err)
	}
	before := len(f.trace())
	if result, err := c.LookupHost(t.Context(), "relay."+d3Domain); err != nil || len(result.Addresses) != 1 {
		t.Fatal(result, err)
	}
	for _, request := range f.trace()[before:] {
		if request.server != d3Two || strings.HasSuffix(request.name, "."+d3Probe) {
			t.Fatal("data used bootstrap/retired resolver or external probe", request)
		}
	}
	if _, err := c.LookupHost(t.Context(), "outside.example.test"); !errors.Is(err, ErrNamespaceScope) {
		t.Fatal("refresh lost namespace confinement", err)
	}
	if len(f.trace()) != before+2 {
		t.Fatal("scope rejection dispatched work after refresh")
	}
}

func TestNamespaceOnlyStillRejectsUnusableDataCapability(t *testing.T) {
	f := d3NewFixture(t)
	namespaceFixture(t, f, func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
		if q.server != d3Bootstrap && q.name == "relay."+d3Domain {
			m.Authoritative, m.RecursionAvailable = false, false
		}
		return nil
	})
	c := d3Client(t, f, func(options *Options) {
		options.QualificationPolicy, options.RecursionProbeZone = QualificationNamespaceOnly, ""
	})
	if result, err := c.LookupHost(t.Context(), "relay."+d3Domain); !errors.Is(err, ErrUnavailable) || len(result.Addresses) != 0 {
		t.Fatal("unusable nonauthoritative/nonrecursive response accepted", result, err)
	}
}

func TestNamespaceOnlyRejectsLateRetiredResultWithoutReplay(t *testing.T) {
	f := d3NewFixture(t)
	c := d3Client(t, f, func(options *Options) {
		options.QualificationPolicy, options.RecursionProbeZone = QualificationNamespaceOnly, ""
	})
	namespaceFixture(t, f, nil)
	d3Warm(t, c)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	namespaceFixture(t, f, func(ctx context.Context, q d3Question, _ *dnsmessage.Message) error {
		if q.name == "late."+d3Domain {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	done := d3QueryAsync(t.Context(), c, "late."+d3Domain)
	d3Await(t, entered, "namespace-only in-flight response")
	f.setMembers(d3Two)
	f.advance(2 * time.Second)
	d3Warm(t, c)
	once.Do(func() { close(release) })
	result := d3Receive(t, done)
	if !errors.Is(result.err, ErrTopologyChanged) || result.result.Message != nil || f.count("late."+d3Domain, dnsmessage.TypeA) != 1 {
		t.Fatal("retired response published/replayed", result, f.trace())
	}
}

func TestNamespaceOnlyRejectsInlineExternalTerminalAndNegativeAliases(t *testing.T) {
	for _, negative := range []bool{false, true} {
		f := d3NewFixture(t)
		origin, middle, outside := "alias."+d3Domain, "middle."+d3Domain, "outside.example.test"
		namespaceFixture(t, f, func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
			if q.server == d3Bootstrap || q.name != origin {
				return nil
			}

			m.Answers = []dnsmessage.Resource{
				d3RR(origin, &dnsmessage.CNAMEResource{CNAME: d3Name(middle)}),
				d3RR(middle, &dnsmessage.CNAMEResource{CNAME: d3Name(outside)}),
			}
			if negative {
				m.RCode = dnsmessage.RCodeNameError
				m.Authorities = []dnsmessage.Resource{d3SOA("example.test")}
			} else {
				m.Answers = append(m.Answers, d3RR(outside, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 80}}))
			}
			return nil
		})
		c := d3Client(t, f, func(options *Options) {
			options.QualificationPolicy, options.RecursionProbeZone = QualificationNamespaceOnly, ""
		})
		if result, err := c.LookupHost(t.Context(), origin); !errors.Is(err, ErrNamespaceScope) || errors.Is(err, ErrNotFound) || len(result.Addresses) != 0 {
			t.Fatal("external terminal/negative proof escaped confinement", result, err)
		}
		if result, err := c.Query(t.Context(), origin, dnsmessage.TypeA); !errors.Is(err, ErrNamespaceScope) || result.Message != nil {
			t.Fatal("raw inline chain escaped confinement", result, err)
		}
		for _, request := range f.trace() {
			if request.name == middle || request.name == outside {
				t.Fatal("inline external chain dispatched another question", request)
			}
		}
	}
}

func TestIPv4SuccessCannotHideAAAANamespaceEscape(t *testing.T) {
	testAddressSuccessCannotHideNamespaceEscape(t, dnsmessage.TypeAAAA, dns.PreferIPv4)
}

func TestIPv6CannotHideANamespaceEscape(t *testing.T) {
	testAddressSuccessCannotHideNamespaceEscape(t, dnsmessage.TypeA, dns.PreferIPv4)
}

func TestHostPolicyIPv6PreferenceCannotHideNamespaceEscape(t *testing.T) {
	for _, failedKind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		t.Run(failedKind.String(), func(t *testing.T) {
			testAddressSuccessCannotHideNamespaceEscape(t, failedKind, dns.PreferIPv6)
		})
	}
}

func testAddressSuccessCannotHideNamespaceEscape(t *testing.T, failedKind dnsmessage.Type, preference dns.AddressPreference) {
	t.Helper()
	f := d3NewFixture(t)
	origin, outside := "alias."+d3Domain, "outside.example.test"
	namespaceFixture(t, f, func(_ context.Context, q d3Question, m *dnsmessage.Message) error {
		if q.server != d3Bootstrap && q.name == origin && q.kind == failedKind {
			m.Answers = []dnsmessage.Resource{d3RR(origin, &dnsmessage.CNAMEResource{CNAME: d3Name(outside)})}
			m.Authorities = nil
		}
		return nil
	})
	c := d3Client(t, f, func(options *Options) {
		options.QualificationPolicy, options.RecursionProbeZone = QualificationNamespaceOnly, ""
		options.DNS.HostPolicies.Application.Preference = preference
	})
	result, err := c.LookupHost(t.Context(), origin)
	if !errors.Is(err, ErrNamespaceScope) || len(result.Addresses) != 0 {
		t.Fatal("partial success hid namespace-policy failure", result, err)
	}
}
