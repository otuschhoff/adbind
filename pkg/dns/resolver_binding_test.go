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
	service, err := startResolverService(nil, address, netutil.Limits{}, nil)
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
	service, err = startResolverService(nil, address, netutil.Limits{}, nil)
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
	t.Parallel()

	provider := &staticDNSProvider{domains: map[string][]string{"example.test": {"192.0.2.1"}}}
	resolver := NewResolverWithOptions(nil, ResolverOptions{PrimaryDomain: "example.test", Topology: provider})
	provider.domains["example.test"] = []string{"192.0.2.2"}
	if got := resolver.GetServerTierManager().DomainServers("example.test"); !reflect.DeepEqual(got, []string{"192.0.2.1"}) {
		t.Fatalf("private resolver adopted unvalidated topology: %v", got)
	}

	other := NewResolverWithOptions(nil, ResolverOptions{
		PrimaryDomain: "other.test",
		Topology:      &staticDNSProvider{domains: map[string][]string{"example.test": {"192.0.2.3"}}},
	})
	resolver.RefreshDomainServersFromTopology()
	if got := resolver.GetServerTierManager().DomainServers("example.test"); !reflect.DeepEqual(got, []string{"192.0.2.2"}) {
		t.Fatalf("explicit refresh did not adopt topology: %v", got)
	}
	if got := other.GetServerTierManager().DomainServers("example.test"); !reflect.DeepEqual(got, []string{"192.0.2.3"}) {
		t.Fatalf("refresh altered the other resolver: %v", got)
	}
	for _, tt := range []struct {
		name string
		r    *CachingResolver
		want string
	}{
		{name: "first", r: resolver, want: "dc.example.test"},
		{name: "second", r: other, want: "dc.other.test"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			service := &ResolverService{resolver: tt.r}
			if got := service.qualifyQueryName("dc."); got != tt.want {
				t.Fatalf("qualified name = %q, want %q", got, tt.want)
			}
		})
	}
}
