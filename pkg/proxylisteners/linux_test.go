//go:build linux

package proxylisteners

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func linuxListenerPlan(t *testing.T, host string, dnsPort, kerberosPort int) *config.Config {
	t.Helper()
	body := fmt.Sprintf("domain: {dns_domain: example.test}\nwinbind: {enabled: false}\n"+
		"listeners:\n  dns: {address: '%s', port: %d}\n  kerberos: {address: '%s', port: %d}\n", host, dnsPort, host, kerberosPort)
	cfg, err := config.ParseOfflineConfigPlan(nil, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func listenerFixturePort(t *testing.T, host string) int {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	}()
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("expected TCP listener address")
	}
	return address.Port
}

func TestLinuxListenerProtocolsAndIndependentRecovery(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		for _, conflict := range []string{"tcp", "udp"} {
			t.Run(host+"-"+conflict, func(t *testing.T) {
				dnsPort, kerberosPort := listenerFixturePort(t, host), listenerFixturePort(t, host)
				for kerberosPort == dnsPort {
					kerberosPort = listenerFixturePort(t, host)
				}
				dnsAddress, kerberosAddress := net.JoinHostPort(host, fmt.Sprint(dnsPort)), net.JoinHostPort(host, fmt.Sprint(kerberosPort))
				occupied := reserve(t, conflict, dnsAddress)
				defer func() {
					if err := occupied.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
						t.Error(err)
					}
				}()
				c := clock()
				fwd := forwarders()
				fwd.LoopGuard = new(netutil.LoopGuard)
				service, err := Start(t.Context(), nil, linuxListenerPlan(t, host, dnsPort, kerberosPort), fwd,
					listeners.Options{Clock: c, Jitter: func() float64 { return .5 }, Event: func(listeners.Event) {}})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := service.Close(); err != nil {
						t.Error(err)
					}
				})
				timer := c.next(t)
				working := "udp"
				if conflict == "udp" {
					working = "tcp"
				}
				deadline := time.Now().Add(3 * time.Second)
				for {
					bound := 0
					for _, endpoint := range service.Snapshot().Endpoints {
						if endpoint.State == "bound" {
							bound++
						}
					}
					if bound == 3 {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("conflict blocked independent transports", service.Snapshot())
					}
					time.Sleep(time.Millisecond)
				}
				request(t, "dns", working, dnsAddress)
				for _, transport := range []string{"tcp", "udp"} {
					request(t, "kerberos", transport, kerberosAddress)
				}
				if err := occupied.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				timer.ch <- time.Now().Add(timer.delay)
				waitHealth(t, service, "ready")
				for _, transport := range []string{"tcp", "udp"} {
					request(t, "dns", transport, dnsAddress)
					request(t, "kerberos", transport, kerberosAddress)
				}
				if err := service.Close(); err != nil {
					t.Fatal(err)
				}
				if err := fwd.LoopGuard.Control("tcp", dnsAddress, nil); err != nil {
					t.Fatal("drained instance retained upstream exclusion", err)
				}
				if !timer.stopped.Load() {
					t.Fatal("retry timer survived shutdown")
				}
			})
		}
	}
}

func TestLinuxDisabledListenersHaveNoRetryWorkers(t *testing.T) {
	cfg, err := config.ParseOfflineConfigPlan(nil, []byte("domain: {dns_domain: example.test}\nwinbind: {enabled: false}\n"+
		"listeners: {dns: {enabled: false}, kerberos: {enabled: false}, ldap: {enabled: false}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	c := clock()
	service, err := Start(context.Background(), nil, cfg, Forwarders{}, listeners.Options{Clock: c})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := service.Close(); err != nil {
			t.Error(err)
		}
	}()
	for _, endpoint := range service.Snapshot().Endpoints {
		if endpoint.State != "disabled" || endpoint.RetryCount != 0 {
			t.Fatal("disabled listener allocated a worker", endpoint)
		}
	}
	select {
	case <-c.timers:
		t.Fatal("disabled listener scheduled retries")
	default:
	}
}
