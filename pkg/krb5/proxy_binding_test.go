package krb5

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/netutil"
	kconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

func TestProxyRequiresBothTransports(t *testing.T) {
	occupied, probe := nettest.ListenPair(t)
	if occupied == nil || probe == nil {
		t.Fatal("paired KDC reservation returned a nil socket")
	}
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	address := occupied.Addr().String()
	owner := new(Owner)
	service, err := owner.StartProxyServiceWithLimits(address, netutil.Limits{})
	if err == nil || service != nil {
		if service != nil {
			if closeErr := service.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		t.Fatal("partial proxy bind reported success")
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
	service, err = owner.StartProxyServiceWithLimits(address, netutil.Limits{})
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

func TestSnapshotKDCForwarderRetainsExplicitRoutes(t *testing.T) {
	upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := upstream.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	done := make(chan error, 1)
	go func() {
		buffer := make([]byte, 65535)
		_, peer, readFromErr := upstream.ReadFrom(buffer)
		if readFromErr != nil {
			done <- readFromErr
			return
		}
		_, writeErr := upstream.WriteTo([]byte("synthetic KDC response"), peer)
		done <- writeErr
	}()
	addresses := []string{upstream.LocalAddr().String()}
	routes := map[string][]string{"EXAMPLE.TEST": addresses}
	forward, err := SnapshotForwarder(nil, routes)
	if err != nil {
		t.Fatal(err)
	}
	addresses[0] = "127.0.0.1:1"
	configuration, err := kconfig.NewFromString("[libdefaults]\n default_realm = EXAMPLE.TEST\n")
	if err != nil {
		t.Fatal(err)
	}
	request, err := messages.NewASReqForTGT("EXAMPLE.TEST", configuration, types.NewPrincipalName(1, "synthetic"))
	if err != nil {
		t.Fatal(err)
	}
	packet, err := request.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	response, realm, kind, err := forward(ctx, packet, "udp")
	if err != nil || string(response) != "synthetic KDC response" || realm != "EXAMPLE.TEST" || kind != "AS-REQ" {
		t.Fatalf("snapshot route changed: realm=%s type=%s error=%v", realm, kind, err)
	}
	if serverErr := <-done; serverErr != nil {
		t.Fatal(serverErr)
	}
	guard := new(netutil.LoopGuard)
	first := NewOwner(nil, RoutingTopology{Routing: dcrouter.NewOwnerWithLoopGuard(nil, guard)})
	second := NewOwner(nil, RoutingTopology{Routing: dcrouter.NewOwnerWithLoopGuard(nil, guard)})
	endpoint := netip.MustParseAddrPort(upstream.LocalAddr().String())
	release := guard.Register([]netip.AddrPort{endpoint})
	defer release()
	for _, owner := range []*Owner{first, second} {
		guarded, err := owner.SnapshotForwarder(map[string][]string{"EXAMPLE.TEST": {endpoint.String()}})
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, err = guarded(ctx, packet, "udp")
		if err == nil || !strings.Contains(err.Error(), "would recurse") {
			t.Fatalf("guarded KDC route was not rejected: %v", err)
		}
	}
	if _, err := SnapshotForwarder(nil, map[string][]string{"EXAMPLE.TEST": {"127.0.0.1:88"}}); err == nil {
		t.Fatal("recursive proxy route accepted")
	}
}
