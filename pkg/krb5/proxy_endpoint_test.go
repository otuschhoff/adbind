package krb5

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestProxyEndpointReportsUnexpectedSocketFailure(t *testing.T) {
	for _, transport := range []string{"tcp", "udp"} {
		t.Run(transport, func(t *testing.T) {
			reservation, udp := nettest.ListenPair(t)
			address := netip.MustParseAddrPort(reservation.Addr().String())
			reservation.Close()
			udp.Close()
			service, err := StartProxyEndpoint(context.Background(), listeners.Endpoint{Service: "kerberos", Transport: transport, Address: address, Enabled: true}, netutil.Limits{}, func(context.Context, []byte, string) ([]byte, string, string, error) { return nil, "", "", nil })
			if err != nil {
				t.Fatal(err)
			}
			defer service.Close()
			if netutil.GuardLocalProxyDial(transport, address.String(), nil) == nil {
				t.Fatal("standalone Kerberos ownership did not exclude recursive upstreams")
			}
			if transport == "tcp" {
				service.tcpLn.Close()
			} else {
				service.udpConn.Close()
			}
			select {
			case err := <-service.Done():
				if err == nil {
					t.Fatal("unexpected listener failure was silent")
				}
			case <-time.After(time.Second):
				t.Fatal("unexpected listener failure not reported")
			}
			if err := service.Close(); err != nil {
				t.Fatal(err)
			}
			if err := netutil.GuardLocalProxyDial(transport, address.String(), nil); err != nil {
				t.Fatal("drained Kerberos endpoint retained exclusion", err)
			}
			if admission := service.work.Admission(); !admission.Stopped || admission.Workers != 0 || admission.Connections != 0 {
				t.Fatalf("resources retained: %+v", admission)
			}
		})
	}
}
