package dns_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

func TestIPv4SurvivesAAAAFailureWithEvidence(t *testing.T) {
	testHostSurvivesFamilyFailure(t, dnsmessage.TypeAAAA)
}

func TestIPv6SurvivesAFailureWithEvidence(t *testing.T) {
	testHostSurvivesFamilyFailure(t, dnsmessage.TypeA)
}

func testHostSurvivesFamilyFailure(t *testing.T, failedKind dnsmessage.Type) {
	t.Helper()
	goodKind, address := dnsmessage.TypeA, netip.MustParseAddr("192.0.2.80")
	if failedKind == dnsmessage.TypeA {
		goodKind, address = dnsmessage.TypeAAAA, netip.MustParseAddr("2001:db8::80")
	}
	for _, test := range []struct {
		name string
		want error
	}{
		{"empty without SOA", dns.ErrMalformed},
		{"NXDOMAIN without SOA", dns.ErrMalformed},
		{"malformed packet", dns.ErrMalformed},
		{"SERVFAIL", dns.ErrUnavailable},
		{"timeout", context.DeadlineExceeded},
		{"transport", io.EOF},
		{"NODATA", nil},
		{"conflicting NXDOMAIN", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
					if request.Message.Questions[0].Type != failedKind {
						return positive(t, request), nil
					}
					switch test.name {
					case "malformed packet":
						return []byte{0}, nil
					case "SERVFAIL":
						return negative(t, request, dnsmessage.RCodeServerFailure, false), nil
					case "timeout":
						<-ctx.Done()
						return nil, ctx.Err()
					case "transport":
						return nil, io.ErrUnexpectedEOF
					case "NODATA":
						return negative(t, request, dnsmessage.RCodeSuccess, true), nil
					case "conflicting NXDOMAIN":
						return negative(t, request, dnsmessage.RCodeNameError, true), nil
					case "NXDOMAIN without SOA":
						return negative(t, request, dnsmessage.RCodeNameError, false), nil
					default:
						return negative(t, request, dnsmessage.RCodeSuccess, false), nil
					}
				})
				client := fixtureClient(t, f, func(o *dns.Options) { o.AttemptTimeout = 50 * time.Millisecond })
				result, err := client.LookupHost(t.Context(), "host.test")
				if err != nil || len(result.Addresses) != 1 || result.Addresses[0] != address ||
					result.Canonical != "host.test." {
					t.Fatalf("lost independently validated %s result: %+v %v", goodKind, result, err)
				}
				foundAnswer := false
				for _, answer := range result.Answers {
					if answer.Kind == goodKind && answer.Server == serverOne {
						foundAnswer = true
					}
				}
				if !foundAnswer {
					t.Fatalf("lost %s provenance: %+v", goodKind, result.Metadata)
				}
				found := false
				for _, issue := range result.Issues {
					if issue.Kind == failedKind && issue.Server == serverOne && (test.want == nil || errors.Is(&issue, test.want)) {
						found = true
					}
				}
				if !found {
					t.Fatalf("lost %s diagnostic evidence (%v): %+v", failedKind, test.want, result.Issues)
				}
				// NXDOMAIN is contradictory diagnostic evidence, not an operation-wide
				// absence: independently validated addresses win by explicit policy.
				requireNoAbsenceSentinel(t, err)
				requireHealthy(t, client)
				if _, err := client.LookupSRV(t.Context(), "_kerberos._tcp.test"); err != nil {
					t.Fatal("family failure poisoned subsequent KDC discovery", err)
				}
				if test.want != nil {
					// The host's partial-success policy must not relax raw DNS
					// validation or turn a failed family into cached negative data.
					_, err := client.Query(t.Context(), "host.test", failedKind)
					if !errors.Is(err, test.want) {
						t.Fatalf("raw %s failure changed: want %v, got %v", failedKind, test.want, err)
					}
				}
				requireDrained(t, client)
			})
		})
	}
}

func TestIPv4PartialSuccessCannotBypassPublication(t *testing.T) {
	testPartialSuccessCannotBypassPublication(t, false, dns.PreferIPv4)
}

func TestIPv6PartialSuccessCannotBypassPublication(t *testing.T) {
	testPartialSuccessCannotBypassPublication(t, true, dns.PreferIPv4)
}

func TestHostPolicyIPv6PreferenceCannotBypassPublication(t *testing.T) {
	for _, firstFails := range []bool{false, true} {
		t.Run(fmt.Sprint(firstFails), func(t *testing.T) {
			testPartialSuccessCannotBypassPublication(t, firstFails, dns.PreferIPv6)
		})
	}
}

func testPartialSuccessCannotBypassPublication(t *testing.T, firstFails bool, preference dns.AddressPreference) {
	t.Helper()
	firstKind := dnsmessage.TypeA
	if preference == dns.PreferIPv6 {
		firstKind = dnsmessage.TypeAAAA
	}
	for _, mode := range []string{"cancel", "deadline", "close", "retire"} {
		t.Run(mode, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
				if request.Message.Questions[0].Type == firstKind {
					if firstFails {
						return negative(t, request, dnsmessage.RCodeSuccess, false), nil
					}
					return positive(t, request), nil
				}
				close(entered)
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if firstFails {
					return positive(t, request), nil
				}
				return negative(t, request, dnsmessage.RCodeSuccess, false), nil
			})
			client := fixtureClient(t, f, func(options *dns.Options) {
				options.HostPolicies.Application.Preference = preference
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "deadline" {
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			}
			type outcome struct {
				result dns.HostResult
				err    error
			}
			done := make(chan outcome, 1)
			go func() {
				result, err := client.LookupHost(ctx, "host.test")
				done <- outcome{result, err}
			}()
			waitSignal(t, entered, "second family after first completion")
			want := context.Canceled
			switch mode {
			case "cancel":
				cancel()
			case "deadline":
				want = context.DeadlineExceeded
				<-ctx.Done()
			case "close":
				want = dns.ErrClosed
				if err := client.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "retire":
				want = dns.ErrTopologyChanged
				if err := client.SetServers([]netip.AddrPort{serverTwo}); err != nil {
					t.Fatal(err)
				}
			}
			close(release)
			select {
			case got := <-done:
				if !errors.Is(got.err, want) || len(got.result.Addresses) != 0 {
					t.Fatalf("partial success bypassed %s: %+v %v", mode, got.result, got.err)
				}
			case <-time.After(fixtureTimeout):
				t.Fatal("host lookup did not drain")
			}
			requireDrained(t, client)
		})
	}
}

func TestIPv4PartialSuccessStillEnforcesAddressCapacity(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		if request.Message.Questions[0].Type == dnsmessage.TypeAAAA {
			return negative(t, request, dnsmessage.RCodeSuccess, false), nil
		}
		message := reply(request)
		for _, last := range []byte{80, 81} {
			message.Answers = append(message.Answers, resource("host.test.", dnsmessage.TypeA,
				&dnsmessage.AResource{A: [4]byte{192, 0, 2, last}}))
		}
		return pack(t, message), nil
	})
	client := fixtureClient(t, f, func(o *dns.Options) { o.MaxAddresses = 1 })
	result, err := client.LookupHost(t.Context(), "host.test")
	if !errors.Is(err, dns.ErrCapacity) || len(result.Addresses) != 0 {
		t.Fatalf("partial success bypassed address capacity: %+v %v", result, err)
	}
}

func TestIPv4RetainsAAAAAliasProcessingFailure(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		if request.Message.Questions[0].Type == dnsmessage.TypeA {
			return positive(t, request), nil
		}
		message := reply(request)
		message.Answers = []dnsmessage.Resource{resource("host.test.", dnsmessage.TypeCNAME,
			&dnsmessage.CNAMEResource{CNAME: name("host.test.")})}
		return pack(t, message), nil
	})
	client := fixtureClient(t, f, nil)
	result, err := client.LookupHost(t.Context(), "host.test")
	if err != nil || len(result.Addresses) != 1 || !result.Addresses[0].Is4() {
		t.Fatalf("AAAA alias failure discarded IPv4: %+v %v", result, err)
	}
	for _, issue := range result.Issues {
		if issue.Stage == "partial_family" && issue.Kind == dnsmessage.TypeAAAA && errors.Is(&issue, dns.ErrInconsistent) {
			return
		}
	}
	t.Fatalf("lost non-wire alias failure: %+v", result.Issues)
}

func TestHostFamilyRetryPreservesExistingBackoff(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		if request.Message.Questions[0].Type == dnsmessage.TypeAAAA {
			return positive(t, request), nil
		}
		return negative(t, request, dnsmessage.RCodeServerFailure, false), nil
	})
	client := fixtureClient(t, f, nil)
	if _, err := client.Query(t.Context(), "host.test", dnsmessage.TypeA); !errors.Is(err, dns.ErrUnavailable) {
		t.Fatal("expected initial A service failure", err)
	}
	result, err := client.LookupHost(t.Context(), "host.test")
	if !errors.Is(err, dns.ErrUnavailable) || len(result.Addresses) != 0 || f.calls.Load() != 1 {
		t.Fatalf("host lookup bypassed a previous operation's backoff: %+v %v calls=%d", result, err, f.calls.Load())
	}
}

func TestIPv6PartialSuccessUsesValidatedCanonicalName(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		if request.Message.Questions[0].Type == dnsmessage.TypeA {
			return negative(t, request, dnsmessage.RCodeNameError, true), nil
		}
		message := reply(request)
		message.Answers = []dnsmessage.Resource{
			resource("host.test.", dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name("terminal.test.")}),
			resource("terminal.test.", dnsmessage.TypeAAAA,
				&dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::80").As16()}),
		}
		return pack(t, message), nil
	})
	client := fixtureClient(t, f, nil)
	result, err := client.LookupHost(t.Context(), "host.test")
	if err != nil || len(result.Addresses) != 1 || !result.Addresses[0].Is6() ||
		result.Canonical != "terminal.test." || len(result.Issues) == 0 {
		t.Fatalf("lost independently validated IPv6 canonical result: %+v %v", result, err)
	}
}

func TestIPv6PartialSuccessStillEnforcesAddressCapacity(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		if request.Message.Questions[0].Type == dnsmessage.TypeA {
			return negative(t, request, dnsmessage.RCodeSuccess, false), nil
		}
		message := reply(request)
		for _, address := range []string{"2001:db8::80", "2001:db8::81"} {
			message.Answers = append(message.Answers, resource("host.test.", dnsmessage.TypeAAAA,
				&dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(address).As16()}))
		}
		return pack(t, message), nil
	})
	client := fixtureClient(t, f, func(o *dns.Options) { o.MaxAddresses = 1 })
	result, err := client.LookupHost(t.Context(), "host.test")
	if !errors.Is(err, dns.ErrCapacity) || len(result.Addresses) != 0 {
		t.Fatalf("IPv6 partial success bypassed address capacity: %+v %v", result, err)
	}
}
