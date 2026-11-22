package krb5

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/netutil"
	kconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

func TestProxyRequiresBothTransports(t *testing.T) {
	occupied, probe := nettest.ListenPair(t)
	probe.Close()
	defer occupied.Close()
	address := occupied.Addr().String()
	service, err := startProxyService(address, netutil.Limits{}, nil)
	if err == nil || service != nil {
		if service != nil {
			service.Close()
		}
		t.Fatal("partial proxy bind reported success")
	}
	udp, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatalf("failed startup leaked UDP listener: %v", err)
	}
	defer udp.Close()
	occupied.Close()
	service, err = startProxyService(address, netutil.Limits{}, nil)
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

func TestSnapshotKDCForwarderRetainsExplicitRoutes(t *testing.T) {
	upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 65535)
		_, peer, readFromErr := upstream.ReadFrom(buffer)
		if readFromErr == nil {
			upstream.WriteTo([]byte("synthetic KDC response"), peer)
		}
	}()
	routes := map[string][]string{"EXAMPLE.TEST": {upstream.LocalAddr().String()}}
	forward, err := SnapshotForwarder(routes)
	if err != nil {
		t.Fatal(err)
	}
	routes["EXAMPLE.TEST"][0] = "127.0.0.1:1"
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
	upstream.Close()
	<-done
	if err != nil || string(response) != "synthetic KDC response" || realm != "EXAMPLE.TEST" || kind != "AS-REQ" {
		t.Fatalf("snapshot route changed: realm=%s type=%s error=%v", realm, kind, err)
	}
	if _, err := SnapshotForwarder(map[string][]string{"EXAMPLE.TEST": {"127.0.0.1:88"}}); err == nil {
		t.Fatal("recursive proxy route accepted")
	}
}
