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

var hostPurposes = []dns.SummaryPurpose{
	dns.PurposeApplication, dns.PurposeDiscovery, dns.PurposeBootstrap,
	dns.PurposeQualification, dns.PurposeRecursion, dns.PurposeDiagnostic,
}

func setHostPolicy(t *testing.T, policies *dns.HostPolicies, purpose dns.SummaryPurpose, policy dns.HostPolicy) {
	t.Helper()
	switch purpose {
	case dns.PurposeApplication:
		policies.Application = policy
	case dns.PurposeDiscovery:
		policies.Discovery = policy
	case dns.PurposeBootstrap:
		policies.Bootstrap = policy
	case dns.PurposeQualification:
		policies.Qualification = policy
	case dns.PurposeRecursion:
		policies.Recursion = policy
	case dns.PurposeDiagnostic:
		policies.Diagnostic = policy
	default:
		t.Fatal("unknown fixture purpose", purpose)
	}
}

func TestHostPoliciesSelectPurposeAndPreference(t *testing.T) {
	for _, purpose := range hostPurposes {
		t.Run(string(purpose), func(t *testing.T) {
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				if request.Message.Questions[0].Name.String() == "broken.test." && request.Message.Questions[0].Type == dnsmessage.TypeAAAA {
					return negative(t, request, dnsmessage.RCodeSuccess, false), nil
				}
				return positive(t, request), nil
			})
			client := fixtureClient(t, f, func(options *dns.Options) {
				setHostPolicy(t, &options.HostPolicies, purpose, dns.HostPolicy{
					OnMalformed: dns.RejectPartial, Preference: dns.PreferIPv6,
				})
			})
			ctx := dns.WithPurpose(t.Context(), purpose)
			result, err := client.LookupHost(ctx, "host.test")
			if err != nil || len(result.Addresses) != 2 || !result.Addresses[0].Is6() || !result.Addresses[1].Is4() {
				t.Fatal("purpose did not select IPv6 preference", result, err)
			}
			if first := nextRequest(t, f); first.Message.Questions[0].Type != dnsmessage.TypeAAAA {
				t.Fatal("preference did not change wire question order", first)
			}
			nextRequest(t, f)
			strict, strictErr := client.LookupHost(ctx, "broken.test")
			if !errors.Is(strictErr, dns.ErrMalformed) || len(strict.Addresses) != 0 {
				t.Fatal("purpose did not select strict malformed policy", strict, strictErr)
			}
			other := dns.PurposeApplication
			if purpose == other {
				other = dns.PurposeDiscovery
			}
			result, err = client.LookupHost(dns.WithPurpose(t.Context(), other), "broken.test")
			if err != nil || len(result.Addresses) != 1 || !result.Addresses[0].Is4() || len(result.Issues) == 0 {
				t.Fatal("policy leaked into another phase", result, err)
			}
		})
	}
}

func TestHostPolicyFailureCategoriesAndBothPreferences(t *testing.T) {
	for _, preference := range []dns.AddressPreference{dns.PreferIPv4, dns.PreferIPv6} {
		for _, failedKind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			for _, mode := range []string{"SERVFAIL", "transport", "timeout", "malformed", "inconsistent", "NXDOMAIN", "NODATA"} {
				for _, reject := range []bool{false, true} {
					t.Run(fmt.Sprintf("preference=%d/failed=%s/%s/reject=%t", preference, failedKind, mode, reject), func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) {
							f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
								if request.Message.Questions[0].Type != failedKind {
									return positive(t, request), nil
								}
								switch mode {
								case "SERVFAIL":
									return negative(t, request, dnsmessage.RCodeServerFailure, false), nil
								case "transport":
									return nil, io.ErrUnexpectedEOF
								case "timeout":
									<-ctx.Done()
									return nil, ctx.Err()
								case "inconsistent":
									message := reply(request)
									message.Answers = []dnsmessage.Resource{resource("host.test.", dnsmessage.TypeCNAME,
										&dnsmessage.CNAMEResource{CNAME: name("host.test.")})}
									return pack(t, message), nil
								case "NXDOMAIN":
									return negative(t, request, dnsmessage.RCodeNameError, true), nil
								case "NODATA":
									return negative(t, request, dnsmessage.RCodeSuccess, true), nil
								default:
									return negative(t, request, dnsmessage.RCodeSuccess, false), nil
								}
							})
							policy := dns.HostPolicy{Preference: preference}
							handling := dns.RejectPartial
							if !reject {
								// Reject all other categories to prove the rules are independent.
								policy.OnFailure, policy.OnTimeout, policy.OnMalformed, policy.OnNXDOMAIN =
									dns.RejectPartial, dns.RejectPartial, dns.RejectPartial, dns.RejectPartial
								handling = dns.AllowPartial
							}
							switch mode {
							case "SERVFAIL", "transport":
								policy.OnFailure = handling
							case "timeout":
								policy.OnTimeout = handling
							case "malformed", "inconsistent":
								policy.OnMalformed = handling
							case "NXDOMAIN":
								policy.OnNXDOMAIN = handling
							}
							client := fixtureClient(t, f, func(options *dns.Options) {
								options.AttemptTimeout = 50 * time.Millisecond
								options.HostPolicies.Application = policy
							})
							result, err := client.LookupHost(t.Context(), "host.test")
							if reject && mode != "NODATA" {
								if err == nil || len(result.Addresses) != 0 {
									t.Fatal("rejected family error returned partial success", result, err)
								}
								requireNoAbsenceSentinel(t, err)
							} else if err != nil || len(result.Addresses) != 1 || len(result.Issues) == 0 ||
								result.Addresses[0].Is4() != (failedKind == dnsmessage.TypeAAAA) {
								t.Fatal("allowed family error discarded validated addresses", result, err)
							}
							requireDrained(t, client)
						})
					})
				}
			}
		}
	}
}

func TestHostPolicyRejectsMixedEndpointFailureCategories(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		if request.Message.Questions[0].Type == dnsmessage.TypeA {
			return positive(t, request), nil
		}
		if request.Server == serverOne {
			return negative(t, request, dnsmessage.RCodeSuccess, false), nil
		}
		return nil, io.ErrUnexpectedEOF
	})
	client := fixtureClient(t, f, func(options *dns.Options) {
		options.Servers = append(options.Servers, serverTwo)
		options.HostPolicies.Application.OnFailure = dns.RejectPartial
	})
	result, err := client.LookupHost(t.Context(), "host.test")
	if err == nil || len(result.Addresses) != 0 || !errors.Is(err, dns.ErrMalformed) {
		t.Fatal("allowed malformed evidence hid a rejected transport failure", result, err)
	}
}

func TestHostPolicyValidationAndUnknownPurpose(t *testing.T) {
	for _, purpose := range hostPurposes {
		for _, field := range []string{"failure", "timeout", "malformed", "NXDOMAIN", "preference"} {
			t.Run(string(purpose)+"/"+field, func(t *testing.T) {
				policy := dns.HostPolicy{}
				switch field {
				case "failure":
					policy.OnFailure = 255
				case "timeout":
					policy.OnTimeout = 255
				case "malformed":
					policy.OnMalformed = 255
				case "NXDOMAIN":
					policy.OnNXDOMAIN = 255
				case "preference":
					policy.Preference = 255
				}
				options := dns.Options{Servers: []netip.AddrPort{serverOne}}
				setHostPolicy(t, &options.HostPolicies, purpose, policy)
				if client, err := dns.New(options); !errors.Is(err, dns.ErrInvalidOptions) || client != nil {
					t.Fatal("invalid phase policy accepted", client, err)
				}
			})
		}
	}
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		return positive(t, request), nil
	})
	client := fixtureClient(t, f, nil)
	if _, err := client.LookupHost(dns.WithPurpose(t.Context(), "unknown"), "host.test"); !errors.Is(err, dns.ErrInvalidOptions) || f.calls.Load() != 0 {
		t.Fatal("unknown purpose silently selected a policy", err, f.calls.Load())
	}
}
