package dns

import (
	"net"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestResolverRequiresBothTransports(t *testing.T) {
	occupied, probe := nettest.ListenPair(t)
	address := occupied.Addr().String()
	probe.Close()
	defer occupied.Close()
	service, err := startResolverService(address, netutil.Limits{}, nil)
	if err == nil || service != nil {
		if service != nil {
			service.Close()
		}
		t.Fatal("partial resolver bind reported success")
	}
	udp, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatalf("failed startup leaked UDP listener: %v", err)
	}
	defer udp.Close()
	occupied.Close()
	service, err = startResolverService(address, netutil.Limits{}, nil)
	if err == nil || service != nil {
		if service != nil {
			service.Close()
		}
		t.Fatal("occupied UDP reported success")
	}
	tcp, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("failed startup leaked TCP listener: %v", err)
	}
	tcp.Close()
}

func TestPrivateDNSResolverRetainsTopologySnapshot(t *testing.T) {
	provider := &staticDNSProvider{domains: map[string][]string{"example.test": {"192.0.2.1"}}}
	previous := getTopologyDNSProvider()
	SetTopologyDNSProvider(provider)
	defer SetTopologyDNSProvider(previous)
	resolver := NewResolverWithOptions(ResolverOptions{PrimaryDomain: "example.test"})
	provider.domains["example.test"] = []string{"192.0.2.2"}
	if got := resolver.GetServerTierManager().DomainServers("example.test"); !reflect.DeepEqual(got, []string{"192.0.2.1"}) {
		t.Fatalf("private resolver adopted unvalidated topology: %v", got)
	}
}
