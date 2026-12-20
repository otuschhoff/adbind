//go:build !windows

package adbind

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
)

func TestRuntimeTopologyReadsOnlyItsOwner(t *testing.T) {
	t.Parallel()

	const dnsDomain = "example.test"
	routing, other := dcrouter.NewOwner(nil), dcrouter.NewOwner(nil)
	snapshot := func() string {
		t.Helper()
		wire, err := json.Marshal(runtimeTopology(routing))
		if err != nil {
			t.Fatal(err)
		}
		return string(wire)
	}

	routing.GetDomainRouter(dnsDomain).SeedProtectedLDAP(dcrouter.DC{FQDN: "dc-one.example.test"})
	before := snapshot()
	other.GetDomainRouter(dnsDomain).SeedProtectedLDAP(dcrouter.DC{FQDN: "dc-other.example.test"})
	if after := snapshot(); after != before {
		t.Fatalf("unrelated owner changed reload topology: %s", after)
	}
	routing.SetDomainSitePreference(dnsDomain, "NewSite", nil)
	if after := snapshot(); after == before || !strings.Contains(after, "NewSite") {
		t.Fatalf("runtime site update missing from reload topology: %s", after)
	}
}
