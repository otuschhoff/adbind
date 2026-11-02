package addns_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/dns"
	"golang.org/x/net/dns/dnsmessage"
)

var _ interface {
	Query(context.Context, string, dnsmessage.Type) (dns.Result, error)
	LookupHost(context.Context, string) (dns.HostResult, error)
	LookupSRV(context.Context, string) (dns.SRVResult, error)
	Refresh(context.Context) (addns.TopologyResult, error)
	Snapshot() addns.Snapshot
	Close(context.Context) error
} = (*addns.Client)(nil)
var _ func(addns.Options) (*addns.Client, error) = addns.New

func TestFrozenADFacadeDeclarations(t *testing.T) {
	for _, contract := range []struct {
		value  any
		fields []string
	}{
		{addns.Options{}, []string{"Domain", "Site", "RecursionProbeZone", "Bootstrap", "BootstrapMethods", "DNS", "MaxCandidates", "MaxAddressesPerCandidate", "ConcurrentProbes", "RefreshTimeout", "Cadence", "MinSpacing", "MaxStale", "QualificationPolicy"}},
		{addns.Server{}, []string{"Address", "Token", "QualifiedAt", "MembershipAt", "AddressAt", "Expires"}},
		{addns.TopologyIssue{}, []string{"Stage", "Host", "Server", "Cause"}},
		{addns.TopologyResult{}, []string{"Generation", "Candidates", "Qualified", "Unverified", "Retired", "LastProbes", "LastAttempts", "MembershipComplete", "LastAttempt", "LastSuccess", "NextRefresh", "NextRetry", "LastError", "Servers", "Issues"}},
		{addns.Snapshot{}, []string{"Closed", "ActiveOperations", "ActiveAttempts", "Topology", "Data"}},
	} {
		declared := reflect.TypeOf(contract.value)
		if declared.NumField() != len(contract.fields) {
			t.Fatal("AD DNS public field inventory changed", declared)
		}
		for index, name := range contract.fields {
			if declared.Field(index).Name != name {
				t.Fatal("AD DNS public field order changed", declared, index, name)
			}
		}
	}
	declared := reflect.TypeOf((*addns.Client)(nil))
	if declared.NumMethod() != 6 {
		t.Fatal("facade method inventory changed", declared.NumMethod())
	}
}
