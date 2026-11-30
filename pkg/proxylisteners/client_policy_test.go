package proxylisteners

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/listeners"
)

func TestConfiguredClientPolicyReachesBothBinders(t *testing.T) {
	for _, accept := range []bool{false, true} {
		name, prefix := "denied", "192.0.2.0/24"
		if accept {
			name, prefix = "allowed", "127.0.0.1/32"
		}
		t.Run(name, func(t *testing.T) {
			dnsTCP, dnsUDP := nettest.ListenPair(t)
			krbTCP, krbUDP := nettest.ListenPair(t)
			dnsAddress := netip.MustParseAddrPort(dnsTCP.Addr().String())
			krbAddress := netip.MustParseAddrPort(krbTCP.Addr().String())
			cfg := plan(t, "127.0.0.1", int(dnsAddress.Port()), int(krbAddress.Port()))
			cfg.Listeners.DNS.AllowedClients = []string{prefix}
			cfg.Listeners.Kerberos.AllowedClients = []string{prefix}
			for _, reservation := range []io.Closer{dnsTCP, dnsUDP, krbTCP, krbUDP} {
				if err := reservation.Close(); err != nil {
					t.Fatal(err)
				}
			}
			forwards := forwarders()
			dnsQuery, krbQuery := forwards.DNS, forwards.Kerberos
			var dnsCalls, krbCalls atomic.Int32
			forwards.DNS = func(ctx context.Context, packet []byte) ([]byte, error) {
				dnsCalls.Add(1)
				return dnsQuery(ctx, packet)
			}
			forwards.Kerberos = func(ctx context.Context, packet []byte, transport string) ([]byte, string, string, error) {
				krbCalls.Add(1)
				return krbQuery(ctx, packet, transport)
			}
			service, err := Start(context.Background(), nil, cfg, forwards, listeners.Options{Event: func(listeners.Event) {}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := service.Close(); err != nil {
					t.Error(err)
				}
			})
			waitHealth(t, service, "ready")
			bound := 0
			for _, endpoint := range service.Snapshot().Endpoints {
				expected := dnsAddress
				switch endpoint.Service {
				case "dns":
				case "kerberos":
					expected = krbAddress
				case "ldap":
					if endpoint.State != "disabled" {
						t.Fatal("fixture unexpectedly enabled LDAP", endpoint)
					}
					continue
				default:
					t.Fatal("unexpected configured service", endpoint)
				}
				if endpoint.Address != expected || endpoint.State != "bound" {
					t.Fatal("configured endpoint does not match the owned fixture", endpoint)
				}
				bound++
				if accept {
					request(t, endpoint.Service, endpoint.Transport, endpoint.Address.String())
				} else {
					assertConfiguredClientDenied(t, endpoint.Transport, endpoint.Address.String())
				}
			}
			if bound != 4 {
				t.Fatal("fixture did not exercise all four DNS/Kerberos endpoints", bound)
			}
			for _, endpoint := range service.Snapshot().Endpoints {
				if endpoint.Service == "ldap" && endpoint.State == "disabled" {
					continue
				}
				if endpoint.State != "bound" || endpoint.RetryCount != 0 || endpoint.Error != "" {
					t.Fatal("client policy altered listener health", endpoint)
				}
			}
			if err := service.Close(); err != nil {
				t.Fatal(err)
			}
			want := int32(0)
			if accept {
				want = 2
			}
			if dnsCalls.Load() != want || krbCalls.Load() != want {
				t.Fatal("configured client policy did not reach both forwarders", dnsCalls.Load(), krbCalls.Load(), want)
			}
		})
	}
}

func assertConfiguredClientDenied(t *testing.T, transport, address string) {
	t.Helper()
	conn, err := net.DialTimeout(transport, address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if deadlineErr := conn.SetDeadline(time.Now().Add(100 * time.Millisecond)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	if transport == "udp" {
		if n, writeErr := conn.Write([]byte{1}); writeErr != nil || n != 1 {
			t.Fatal("denial probe publication failed", n, writeErr)
		}
	}
	n, err := conn.Read(make([]byte, 1))
	if transport == "tcp" {
		if n != 0 || !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, syscall.ECONNABORTED) {
			t.Fatal("configured peer was not rejected before framing", n, err)
		}
	} else {
		var timeout net.Error
		if n != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatal("configured UDP peer was not dropped", n, err)
		}
	}
}
