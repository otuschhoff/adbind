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
		global := dcrouter.GetDomainRouter(dnsDomain)
		global.UpdateDomainSRV([]*net.SRV{{Target: "dc.old.test.", Port: 389}},
			func(string) ([]string, error) { return []string{"192.0.2.1"}, nil })
		d, err := New(Config{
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
		global.UpdateDomainSRV([]*net.SRV{{Target: "dc.new.test.", Port: 389}},
			func(string) ([]string, error) { return []string{"192.0.2.2"}, nil })
		want := "dc.old.test"
		if follow {
			want = "dc.new.test"
		}
		actual := d.Router().GetAllDCs()
		if len(actual) != 1 || actual[0].FQDN != want {
			t.Fatalf("follow=%v adopted wrong topology: %v", follow, actual)
		}
		if (d.Router() == global) != follow {
			t.Fatalf("follow=%v did not preserve router ownership", follow)
		}
	}
}
