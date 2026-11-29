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
	if occupied == nil || probe == nil {
		t.Fatal("paired DNS reservation returned a nil socket")
	}
	address := occupied.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	service, err := startResolverService(address, netutil.Limits{}, nil)
	if err == nil || service != nil {
		if service != nil {
			if closeErr := service.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		t.Fatal("partial resolver bind reported success")
	}
	udp, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatalf("failed startup leaked UDP listener: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := udp.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if closeErr := occupied.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	service, err = startResolverService(address, netutil.Limits{}, nil)
	if err == nil || service != nil {
		if service != nil {
			if closeErr := service.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		t.Fatal("occupied UDP reported success")
	}
	tcp, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("failed startup leaked TCP listener: %v", err)
	}
	if err := tcp.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateDNSResolverRetainsTopologySnapshot(t *testing.T) {
	provider := &staticDNSProvider{domains: map[string][]string{"example.test": {"192.0.2.1"}}}
	previous := snapshotTopology().provider
	SetTopologyDNSProvider(provider)
	defer SetTopologyDNSProvider(previous)
	resolver := NewResolverWithOptions(ResolverOptions{PrimaryDomain: "example.test"})
	provider.domains["example.test"] = []string{"192.0.2.2"}
	if got := resolver.GetServerTierManager().DomainServers("example.test"); !reflect.DeepEqual(got, []string{"192.0.2.1"}) {
		t.Fatalf("private resolver adopted unvalidated topology: %v", got)
	}
}
