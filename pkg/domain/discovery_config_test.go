package domain

import (
	"net"
	"testing"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
)

func TestExternalInfrastructureDiscoveryIsExplicit(t *testing.T) {
	for _, follow := range []bool{false, true} {
		dnsDomain := "frozen-generation-w14.test"
		if follow {
			dnsDomain = "live-generation-w14.test"
		}
		routing := dcrouter.NewOwner(nil)
		live := routing.GetDomainRouter(dnsDomain)
		live.UpdateDomainSRV([]*net.SRV{{Target: "dc.old.test.", Port: 389}},
			func(string) ([]string, error) { return []string{"192.0.2.1"}, nil })
		d, err := New(nil, Config{
			Routing:   routing,
			DNSDomain: dnsDomain, KerberosKeytab: "fixture.keytab",
			KerberosPrincipal: "HOST$@EXAMPLE.TEST", ExternalInfrastructure: true, FollowDiscovery: follow,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := d.Close(); err != nil {
				t.Error(err)
			}
		})
		live.UpdateDomainSRV([]*net.SRV{{Target: "dc.new.test.", Port: 389}},
			func(string) ([]string, error) { return []string{"192.0.2.2"}, nil })
		want := "dc.old.test"
		if follow {
			want = "dc.new.test"
		}
		actual := d.Router().GetAllDCs()
		if len(actual) != 1 || actual[0].FQDN != want {
			t.Fatalf("follow=%v adopted wrong topology: %v", follow, actual)
		}
		if (d.Router() == live) != follow {
			t.Fatalf("follow=%v did not preserve router ownership", follow)
		}
	}
}
