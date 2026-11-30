package krb5

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestProxyEndpointReportsUnexpectedSocketFailure(t *testing.T) {
	for _, fault := range []struct {
		transport string
		deadline  bool
	}{{"tcp", false}, {"udp", false}, {"tcp", true}, {"udp", true}} {
		name := fault.transport
		if fault.deadline {
			name += "-deadline"
		}
		t.Run(name, func(t *testing.T) {
			transport := fault.transport
			reservation, udp := nettest.ListenPair(t)
			address := netip.MustParseAddrPort(reservation.Addr().String())
			if err := reservation.Close(); err != nil {
				t.Fatal(err)
			}
			if err := udp.Close(); err != nil {
				t.Fatal(err)
			}
			guard := new(netutil.LoopGuard)
			service, err := StartProxyEndpoint(context.Background(), nil, listeners.Endpoint{Service: "kerberos", Transport: transport, Address: address, Enabled: true}, netutil.Limits{}, guard, func(context.Context, []byte, string) ([]byte, string, string, error) { return nil, "", "", nil })
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if closeErr := service.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			})
			if guard.Control(transport, address.String(), nil) == nil {
				t.Fatal("standalone Kerberos ownership did not exclude recursive upstreams")
			}
			switch {
			case fault.deadline && transport == "tcp":
				tcp, ok := service.tcpLn.(*net.TCPListener)
				if !ok {
					t.Fatal("expected a TCP listener")
				}
				err = tcp.SetDeadline(time.Now())
			case fault.deadline:
				err = service.udpConn.SetReadDeadline(time.Now())
			case transport == "tcp":
				err = service.tcpLn.Close()
			default:
				err = service.udpConn.Close()
			}
			if err != nil {
				t.Fatal("socket failure setup failed", err)
			}
			select {
			case err := <-service.Done():
				if err == nil {
					t.Fatal("unexpected listener failure was silent")
				}
				if fault.deadline {
					var timeout net.Error
					if !errors.As(err, &timeout) || !timeout.Timeout() {
						t.Fatal("socket deadline lost its cause", err)
					}
				} else if !errors.Is(err, net.ErrClosed) {
					t.Fatal("closed socket lost its cause", err)
				}
			case <-time.After(time.Second):
				t.Fatal("unexpected listener failure not reported")
			}
			if err := service.Close(); err != nil {
				t.Fatal(err)
			}
			if err := guard.Control(transport, address.String(), nil); err != nil {
				t.Fatal("drained Kerberos endpoint retained exclusion", err)
			}
			if admission := service.work.Admission(); !admission.Stopped || admission.Workers != 0 || admission.Connections != 0 ||
				admission.ReservedBytes != 0 || admission.RejectedConnections != 0 || admission.RejectedWork != 0 {
				t.Fatalf("resources retained: %+v", admission)
			}
		})
	}
}
