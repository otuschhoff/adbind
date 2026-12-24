package krb5

import (
	"context"
	"net/netip"
	"testing"

	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestProxyListenerDrainParity(t *testing.T) {
	nettest.CheckListenerDrain(t, func(t *testing.T, transport string, limits netutil.Limits, handle func(context.Context)) nettest.ListenerDrainFixture {
		forward := func(ctx context.Context, _ []byte, _ string) ([]byte, string, string, error) {
			handle(ctx)
			return nil, "", "", ctx.Err()
		}
		tcp, udp := nettest.ListenPair(t)
		address := netip.MustParseAddrPort(tcp.Addr().String())
		if err := tcp.Close(); err != nil {
			t.Fatal(err)
		}
		if err := udp.Close(); err != nil {
			t.Fatal(err)
		}
		var service *ProxyService
		var err error
		guard := new(netutil.LoopGuard)
		if transport == "legacy" {
			service, err = StartProxyServiceWithForwarder(nil, address.String(), limits, forward)
		} else {
			service, err = StartProxyEndpoint(context.Background(), nil, listeners.Endpoint{
				Service: "kerberos", Transport: transport, Address: address, Enabled: true,
			}, limits, guard, forward)
		}
		if err != nil {
			t.Fatal(err)
		}
		var bound string
		if transport == "tcp" {
			bound = service.tcpLn.Addr().String()
		} else {
			bound = service.udpConn.LocalAddr().String()
		}
		return nettest.ListenerDrainFixture{
			Guard:   guard,
			Address: bound, Close: service.Close, Done: service.Done(),
			Work: service.work, FrameBytes: 4, RequestBytes: 12 * maxKRBFrame,
		}
	})
}
