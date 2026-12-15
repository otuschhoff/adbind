package proxylisteners

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

func enableLDAP(cfg *config.Config, port int) {
	enabled := true
	cfg.Listeners.LDAP = &config.ListenerConfig{Enabled: &enabled, Address: "127.0.0.1", Port: &port}
}

func TestLDAPConflictRecoveryKeepsDNSAndKerberosReady(t *testing.T) {
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := occupied.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Error(closeErr)
		}
	})
	cfg := plan(t, "127.0.0.1", 1053, 1088)
	enableLDAP(cfg, socketPort(t, occupied.Addr()))
	fwd := forwarders()
	fwd.LoopGuard = new(netutil.LoopGuard)
	fwd.LDAPStateDirectory = filepath.Join(t.TempDir(), "private")
	c := clock()
	service, err := Start(context.Background(), nil, cfg, fwd, listeners.Options{Clock: c, Jitter: func() float64 { return .5 }, Event: func(listeners.Event) {}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := service.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	timer := c.next(t)
	waitHealth(t, service, "degraded")
	deadline := time.Now().Add(3 * time.Second)
	for {
		bound := 0
		for _, endpoint := range service.Snapshot().Endpoints {
			if endpoint.Service != "ldap" && endpoint.State == "bound" {
				bound++
			}
		}
		if bound == 4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("unconflicted DNS/Kerberos transports did not become ready", service.Snapshot())
		}
		time.Sleep(time.Millisecond)
	}
	for _, transport := range []string{"tcp", "udp"} {
		request(t, "dns", transport, "127.0.0.1:1053")
		request(t, "kerberos", transport, "127.0.0.1:1088")
	}
	if closeErr := occupied.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if timer.delay != 5*time.Second {
		t.Fatal("LDAP did not inherit W03 retry policy", timer.delay)
	}
	timer.ch <- time.Now().Add(timer.delay)
	waitHealth(t, service, "ready")
	address := occupied.Addr().String()
	client, err := ldap.DialURL("ldap://" + address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := client.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	client.SetTimeout(time.Second)
	result, err := client.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 1, false, "(objectClass=*)", []string{"supportedLDAPVersion"}, nil))
	if err != nil || len(result.Entries) != 1 || result.Entries[0].GetAttributeValue("supportedLDAPVersion") != "3" {
		t.Fatal("recovered LDAP socket failed wire qualification", result, err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	if err := reserve(t, "tcp", address).Close(); err != nil {
		t.Fatal(err)
	}
	if err := fwd.LoopGuard.Control("tcp4", address, nil); err != nil {
		t.Fatal("LDAP recursion exclusion survived successful drain", err)
	}
	if !timer.stopped.Load() {
		t.Fatal("LDAP recovery timer leaked")
	}
}

func TestLDAPCertificatePreflightAndDisabledIsolation(t *testing.T) {
	cfg := plan(t, "127.0.0.1", 1053, 1088)
	missing := filepath.Join(t.TempDir(), "must-not-be-created")
	fwd := forwarders()
	fwd.LDAPStateDirectory = missing
	service, err := Start(context.Background(), nil, cfg, fwd, listeners.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("disabled LDAP touched certificate state", err)
	}
	enableLDAP(cfg, 1389)
	fwd.LDAPStateDirectory = ""
	if service, err := Start(context.Background(), nil, cfg, fwd, listeners.Options{}); service != nil || err == nil {
		t.Fatal("enabled LDAP generated identity without explicit private state")
	}
	cfg.Listeners.LDAP.TLSCertificate = filepath.Join(t.TempDir(), "missing-cert.pem")
	cfg.Listeners.LDAP.TLSPrivateKey = filepath.Join(t.TempDir(), "missing-key.pem")
	fwd.LDAPStateDirectory = missing
	if service, err := Start(context.Background(), nil, cfg, fwd, listeners.Options{}); service != nil || err == nil {
		t.Fatal("invalid supplied identity silently fell back")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("supplied identity failure generated a replacement", err)
	}
	if err := reserve(t, "tcp", "127.0.0.1:1053").Close(); err != nil {
		t.Fatal(err)
	}
}
