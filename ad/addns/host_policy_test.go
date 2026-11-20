package addns

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

func TestHostPoliciesSeparateBootstrapAndApplication(t *testing.T) {
	for _, strictBootstrap := range []bool{false, true} {
		t.Run(map[bool]string{false: "liberal", true: "strict"}[strictBootstrap], func(t *testing.T) {
			f := d3NewFixture(t)
			f.setHook(func(_ context.Context, q d3Question, message *dnsmessage.Message) error {
				if q.kind == dnsmessage.TypeAAAA {
					message.Answers, message.Authorities = nil, nil
				}
				return nil
			})
			client := d3Client(t, f, func(options *Options) {
				options.DNS.HostPolicies.Application.OnMalformed = dns.RejectPartial
				if strictBootstrap {
					options.DNS.HostPolicies.Bootstrap.OnMalformed = dns.RejectPartial
				}
			})
			result, err := client.Refresh(t.Context())
			if strictBootstrap {
				if err == nil || len(result.Servers) != 0 {
					t.Fatal("strict bootstrap accepted malformed family", result, err)
				}
				return
			}
			if err != nil || len(result.Servers) == 0 {
				t.Fatal("application policy leaked into bootstrap", result, err)
			}
			if lookup, lookupErr := client.LookupHost(t.Context(), "relay."+d3Domain); !errors.Is(lookupErr, dns.ErrMalformed) || len(lookup.Addresses) != 0 {
				t.Fatal("application policy not enforced by lazy data owner", lookup, lookupErr)
			}
			resultHost, err := client.LookupHost(dns.WithPurpose(t.Context(), dns.PurposeDiscovery), "relay."+d3Domain)
			if err != nil || len(resultHost.Addresses) != 1 || len(resultHost.Issues) == 0 {
				t.Fatal("application policy leaked into discovery", resultHost, err)
			}
		})
	}
}

func TestHostPoliciesValidateBeforeLazyBootstrap(t *testing.T) {
	options := Options{
		Domain: "example.test", QualificationPolicy: QualificationOptimistic,
		DNS: dns.Options{HostPolicies: dns.HostPolicies{Diagnostic: dns.HostPolicy{OnTimeout: 255}}},
	}
	if client, err := New(options); !errors.Is(err, ErrInvalidOptions) || client != nil {
		t.Fatal("lazy bootstrap accepted invalid phase policy", client, err)
	}
}

func TestRecursionIPv6PreferencePreservesProofRequirements(t *testing.T) {
	for _, mode := range []string{"positive", "NODATA", "malformed", "coowner", "multicast", "unspecified", "mapped-unspecified", "mapped-multicast"} {
		t.Run(mode, func(t *testing.T) {
			f := d3NewFixture(t)
			f.setHook(func(_ context.Context, q d3Question, message *dnsmessage.Message) error {
				if !strings.HasSuffix(q.name, "."+d3Probe) {
					return nil
				}
				if q.kind != dnsmessage.TypeAAAA {
					t.Error("recursion preference did not select AAAA", q)
				}
				message.Answers, message.Authorities = nil, nil
				address := netip.MustParseAddr("2001:db8::80")
				switch mode {
				case "NODATA":
					message.Authorities = []dnsmessage.Resource{d3SOA(d3Probe)}
					return nil
				case "malformed":
					return nil
				case "coowner":
					message.Answers = []dnsmessage.Resource{d3RR(q.name, &dnsmessage.CNAMEResource{CNAME: d3Name("other." + d3Probe)})}
				case "multicast":
					address = netip.MustParseAddr("ff02::1")
				case "unspecified":
					address = netip.IPv6Unspecified()
				case "mapped-unspecified":
					address = netip.MustParseAddr("::ffff:0.0.0.0")
				case "mapped-multicast":
					address = netip.MustParseAddr("::ffff:224.0.0.1")
				}
				message.Answers = append(message.Answers, d3RR(q.name, &dnsmessage.AAAAResource{AAAA: address.As16()}))
				return nil
			})
			client := d3Client(t, f, func(options *Options) {
				options.DNS.HostPolicies.Recursion.Preference = dns.PreferIPv6
			})
			result, err := client.Refresh(t.Context())
			if mode == "positive" || mode == "NODATA" {
				if err != nil || len(result.Servers) == 0 {
					t.Fatal("valid IPv6 recursion proof rejected", result, err)
				}
			} else if err == nil || len(result.Servers) != 0 {
				t.Fatal("liberal host policy weakened recursion proof", result, err)
			}
		})
	}
}

func TestDiagnosticIPv6PreferenceIsIndependent(t *testing.T) {
	f := d3NewFixture(t)
	optimisticFixture(f, func(_ context.Context, q d3Question, message *dnsmessage.Message) error {
		if q.name == externalHost {
			message.RCode = dnsmessage.RCodeServerFailure
		}
		if strings.HasSuffix(q.name, "."+diagnosticZone) {
			if q.kind != dnsmessage.TypeAAAA {
				t.Error("diagnostic preference did not select AAAA", q)
			}
			message.Answers = []dnsmessage.Resource{d3RR(q.name, &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::80").As16()})}
		}
		return nil
	})
	client, log := optimisticClient(t, f, true, func(options *Options) {
		options.DNS.HostPolicies.Diagnostic.Preference = dns.PreferIPv6
	})
	_, original := client.LookupHost(t.Context(), externalHost)
	_ = receipt(t, original)
	before := client.Snapshot()
	report := client.Diagnose(t.Context(), original)
	if !report.Ran || report.Outcome != DiagnosticAnswered || !equalSnapshots(before, client.Snapshot()) {
		t.Fatal("IPv6 diagnostic failed or changed topology/health", report)
	}
	log.mu.Lock()
	defer log.mu.Unlock()
	for _, event := range log.summaries {
		if event.Purpose == dns.PurposeDiagnostic {
			if event.Type != dnsmessage.TypeAAAA {
				t.Fatal("diagnostic summary lost query type", event)
			}
			return
		}
	}
	t.Fatal("missing diagnostic summary")
}
