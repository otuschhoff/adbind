package dcrouter

import (
	"net/netip"
	"testing"
)

func TestProtectedSeedIsPrivateBoundedMetadataWithoutProbes(t *testing.T) {
	original := NewRouter()
	fork := original.Fork()
	controller := DC{FQDN: "DC.EXAMPLE.TEST.", IPs: []netip.Addr{netip.MustParseAddr("127.0.0.9")}}
	fork.SeedProtectedLDAP(controller)
	controllers := fork.GetAllDCsWithRole(DCRoleLDAP)
	if len(controllers) != 1 || controllers[0].FQDN != "dc.example.test" || len(controllers[0].IPs) != 1 {
		t.Fatal("protected endpoint not pinned", controllers)
	}
	controller.IPs[0] = netip.MustParseAddr("127.0.0.10")
	if fork.GetAllDCsWithRole(DCRoleLDAP)[0].IPs[0].String() != "127.0.0.9" {
		t.Fatal("seed aliased mutable caller input")
	}
	if len(original.GetAllDCs()) != 0 || fork.Health("dc.example.test", DCRoleLDAP).Status == HealthHealthy {
		t.Fatal("metadata seed modified process topology or pretended to perform a probe")
	}
}
