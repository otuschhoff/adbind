package dns_test

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

var _ interface {
	Query(context.Context, string, dnsmessage.Type) (dns.Result, error)
	LookupHost(context.Context, string) (dns.HostResult, error)
	LookupSRV(context.Context, string) (dns.SRVResult, error)
} = (*dns.Client)(nil)

var _ interface {
	SetServers([]netip.AddrPort) error
	Snapshot() dns.Snapshot
	Close(context.Context) error
} = (*dns.Client)(nil)

var (
	_ func(dns.Options) (*dns.Client, error)                    = dns.New
	_ func(context.Context, dns.SummaryPurpose) context.Context = dns.WithPurpose
	_ error                                                     = (*dns.Failure)(nil)
)

func TestFrozenDNSDeclarations(t *testing.T) {
	for _, contract := range []struct {
		value  any
		fields []string
	}{
		{dns.Options{}, []string{
			"Servers", "Timeout", "AttemptTimeout", "MaxOperations", "MaxAttempts",
			"ConcurrentServers", "MaxServers", "MaxAliases", "MaxRecords", "MaxAddresses", "MaxMessageBytes", "DialContext", "Observe", "Hooks", "Summary", "SummaryContext", "HostPolicies",
		}},
		{dns.HostPolicy{}, []string{"OnFailure", "OnTimeout", "OnMalformed", "OnNXDOMAIN", "Preference"}},
		{dns.HostPolicies{}, []string{"Application", "Discovery", "Bootstrap", "Qualification", "Recursion", "Diagnostic"}},
		{dns.SummaryEvent{}, []string{
			"Scope", "LookupID", "QuestionID", "Operation", "Purpose", "Name", "Type", "Duration",
			"Outcome", "Winner", "Responses", "ServersQueried", "Attempts",
		}},
		{dns.SummaryResponse{}, []string{"Server", "Address", "Transport", "RCode"}},
		{dns.Event{}, []string{"Stage", "Kind", "Server", "Generation", "Duration", "Err"}},
		{dns.Failure{}, []string{"Stage", "Kind", "Server", "Cause"}},
		{dns.Metadata{}, []string{"Generation", "Answers", "Issues"}},
		{dns.Answer{}, []string{"Server", "Kind", "Generation"}},
		{dns.Result{}, []string{"Message", "Metadata"}},
		{dns.HostResult{}, []string{"Addresses", "Canonical", "Metadata"}},
		{dns.SRVResult{}, []string{"Records", "Canonical", "Metadata"}},
		{dns.EndpointState{}, []string{"Server", "Failures", "NextAttempt"}},
		{dns.Snapshot{}, []string{"Generation", "Closed", "ActiveOperations", "ActiveAttempts", "Servers"}},
	} {
		declared := reflect.TypeOf(contract.value)
		if declared.NumField() != len(contract.fields) {
			t.Fatal("DNS public field inventory changed", declared)
		}

		for index, name := range contract.fields {
			if declared.Field(index).Name != name {
				t.Fatal("DNS public field order changed", declared, index, name)
			}
		}
	}
}

func TestMappedInvalidDNSEndpoints(t *testing.T) {
	for _, server := range []string{"[::ffff:0.0.0.0]:53", "[::ffff:224.0.0.1]:53"} {
		client, err := dns.New(dns.Options{Servers: []netip.AddrPort{netip.MustParseAddrPort(server)}})
		if client != nil {
			if closeErr := client.Close(t.Context()); closeErr != nil {
				t.Fatal(closeErr)
			}
		}
		if !errors.Is(err, dns.ErrInvalidOptions) {
			t.Fatal("mapped invalid destination accepted", server, err)
		}
	}
}
