package dns

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestResolverClientPolicy(t *testing.T) {
	nettest.CheckClientPolicy(t, func(t *testing.T, transport string, address netip.AddrPort, allowed []netip.Prefix, handle func([]byte) []byte) nettest.ListenerDrainFixture {
		service, err := StartResolverEndpoint(context.Background(), nil, listeners.Endpoint{
			Service: "dns", Transport: transport, Address: address, Enabled: true, AllowedClients: allowed,
		}, netutil.Limits{MaxConnections: 1, MaxWorkers: 1, MaxBytes: 32 << 20, ShutdownTimeout: time.Second}, nil,
			func(_ context.Context, packet []byte) ([]byte, error) { return handle(packet), nil })
		if err != nil {
			t.Fatal(err)
		}
		return nettest.ListenerDrainFixture{
			Address: address.String(), Close: service.Close, Done: service.Done(),
			Work: service.work, FrameBytes: 2,
		}
	})
}
