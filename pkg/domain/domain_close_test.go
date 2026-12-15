package domain

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

func TestDomainCloseRetainsBlockedInfrastructure(t *testing.T) {
	for _, transport := range []string{"legacy", "udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			guard := new(netutil.LoopGuard)
			d, err := newFailoverDomain()
			if err != nil {
				t.Fatal(err)
			}
			dnsRelease, krbRelease := make(chan struct{}), make(chan struct{})
			var releaseDNS, releaseKRB sync.Once
			unblockDNS := func() { releaseDNS.Do(func() { close(dnsRelease) }) }
			unblockKRB := func() { releaseKRB.Do(func() { close(krbRelease) }) }
			dnsEntered, krbEntered := make(chan struct{}), make(chan struct{})
			limits := netutil.Limits{ShutdownTimeout: 20 * time.Millisecond}
			dnsAddress, krbAddress := domainDrainAddress(t), domainDrainAddress(t)
			query := func(ctx context.Context, _ []byte) ([]byte, error) {
				close(dnsEntered)
				<-dnsRelease
				d.mu.RLock()
				if len(d.dcClients) != 0 {
					t.Error("DNS callback observed unexpected LDAP admission")
				}
				d.mu.RUnlock()
				return nil, ctx.Err()
			}
			forward := func(ctx context.Context, _ []byte, _ string) ([]byte, string, string, error) {
				close(krbEntered)
				<-krbRelease
				d.mu.RLock()
				if len(d.dcClients) != 0 {
					t.Error("Kerberos callback observed unexpected LDAP admission")
				}
				d.mu.RUnlock()
				return nil, "", "", ctx.Err()
			}
			var resolver *dns.ResolverService
			if transport == "legacy" {
				resolver, err = dns.StartResolverServiceWithHandler(nil, dnsAddress.String(), limits, query)
			} else {
				resolver, err = dns.StartResolverEndpoint(t.Context(), nil, listeners.Endpoint{
					Service: "dns", Transport: transport, Address: dnsAddress, Enabled: true,
				}, limits, guard, query)
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				unblockDNS()
				if closeErr := resolver.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			})
			var proxy *krb5.ProxyService
			if transport == "legacy" {
				proxy, err = krb5.StartProxyServiceWithForwarder(nil, krbAddress.String(), limits, forward)
			} else {
				proxy, err = krb5.StartProxyEndpoint(t.Context(), nil, listeners.Endpoint{
					Service: "kerberos", Transport: transport, Address: krbAddress, Enabled: true,
				}, limits, guard, forward)
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				unblockKRB()
				if err := proxy.Close(); err != nil {
					t.Error(err)
				}
			})
			d.dnsResolverSvc, d.krbProxySvc = resolver, proxy
			t.Cleanup(func() {
				unblockDNS()
				unblockKRB()
				if err := d.Close(); err != nil {
					t.Error(err)
				}
			})
			domainDrainRequest(t, transport, dnsAddress, 2, dnsEntered)
			domainDrainRequest(t, transport, krbAddress, 4, krbEntered)

			if err := d.WithContext(t.Context()).Close(); err == nil {
				t.Error("domain hid outstanding DNS and Kerberos drains")
			} else if !strings.Contains(err.Error(), "dns") || !strings.Contains(err.Error(), "kerberos") {
				t.Error("domain did not identify both failed children", err)
			}
			if d.dnsResolverSvc != resolver || d.krbProxySvc != proxy {
				t.Error("domain discarded failed child ownership")
			}
			if err := d.machineService.ValidateMachineConfig(d.machineConfig(), ""); err != nil {
				t.Error("domain released credentials before child drain", err)
			}
			if err := d.EnsureDNS(t.Context()); !errors.Is(err, ErrStopped) {
				t.Error("stopped domain admitted DNS startup", err)
			}
			if err := d.EnsureKRB(t.Context()); !errors.Is(err, ErrStopped) {
				t.Error("stopped domain admitted Kerberos startup", err)
			}
			if transport != "legacy" {
				for _, address := range []netip.AddrPort{dnsAddress, krbAddress} {
					if guard.Control(transport, address.String(), nil) == nil {
						t.Error("failed drain released recursion exclusion")
					}
				}
			}

			unblockDNS()
			if err := d.Close(); err == nil {
				t.Error("remaining Kerberos drain was lost")
			}
			if d.dnsResolverSvc != nil || d.krbProxySvc != proxy {
				t.Error("retry did not retain only the failed child")
			}
			unblockKRB()
			if err := d.Close(); err != nil {
				t.Fatal("released callbacks did not rejoin", err)
			}
			if d.dnsResolverSvc != nil || d.krbProxySvc != nil {
				t.Fatal("clean drain retained child owners")
			}
			if err := d.machineService.ValidateMachineConfig(d.machineConfig(), ""); err == nil {
				t.Fatal("clean drain retained owned credential admission")
			}
			if err := d.Close(); err != nil {
				t.Fatal("repeated clean close failed", err)
			}
			if transport != "legacy" {
				for _, address := range []netip.AddrPort{dnsAddress, krbAddress} {
					if err := guard.Control(transport, address.String(), nil); err != nil {
						t.Error("successful drain retained recursion exclusion", err)
					}
				}
			}
		})
	}
}

func TestDomainCloseRetainsBorrowedLDAPBeforeCredentials(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	d.cfg.ServiceLimits.ShutdownTimeout = 20 * time.Millisecond
	client := &ldapclient.ADClient{}
	d.dcClients["dc.test"] = client
	release, ok := d.borrowLDAPClient(ldapClientCandidate{fqdn: "dc.test", client: client})
	if !ok {
		t.Fatal("client was not borrowed")
	}
	t.Cleanup(func() {
		release()
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := d.Close(); err == nil {
		t.Error("domain hid a borrowed LDAP transport")
	}
	if !d.ldapRetired[client] || d.ldapBorrowers[client] != 1 || len(d.dcClients) != 0 {
		t.Error("domain failed to fence and retain the leased transport")
	}
	if err := d.machineService.ValidateMachineConfig(d.machineConfig(), ""); err != nil {
		t.Error("domain released credentials before LDAP lease drain", err)
	}
	release()
	release()
	if err := d.Close(); err != nil {
		t.Fatal("released LDAP owner did not rejoin", err)
	}
	if len(d.ldapBorrowers) != 0 || len(d.ldapRetired) != 0 {
		t.Fatal("released LDAP owner was retained")
	}
}

func TestDomainCloseLDAPDrainUsesOneExactBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, err := newFailoverDomain()
		if err != nil {
			t.Fatal(err)
		}
		const budget = 20 * time.Millisecond
		d.cfg.ServiceLimits.ShutdownTimeout = budget
		var releases []func()
		for _, host := range []string{"a.test", "b.test"} {
			client := &ldapclient.ADClient{}
			d.dcClients[host] = client
			release, ok := d.borrowLDAPClient(ldapClientCandidate{fqdn: host, client: client})
			if !ok {
				t.Fatal("current client could not be borrowed")
			}
			releases = append(releases, release)
		}
		result := make(chan error, 1)
		start := time.Now()
		go func() { result <- d.Close() }()
		<-d.stopCh
		synctest.Wait()
		time.Sleep(budget - time.Millisecond)
		releases[0]()
		synctest.Wait()
		time.Sleep(time.Millisecond - time.Nanosecond)
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatal("LDAP drain returned before its exact budget", err)
		default:
		}
		if err := d.machineService.ValidateMachineConfig(d.machineConfig(), ""); err != nil {
			t.Fatal("LDAP wait released credentials early", err)
		}
		time.Sleep(time.Nanosecond)
		if err := <-result; !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != budget {
			t.Fatal("LDAP progress reset or lost its deadline", err, time.Since(start))
		}
		releases[1]()
		if err := d.Close(); err != nil {
			t.Fatal("timed-out LDAP drain could not be rejoined", err)
		}
	})
}

func TestDomainClosePreservesPersistentChildAndLDAPCauses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, err := newFailoverDomain()
		if err != nil {
			t.Fatal(err)
		}
		d.cfg.ServiceLimits.ShutdownTimeout = 20 * time.Millisecond
		client := &ldapclient.ADClient{}
		d.dcClients["dc.test"] = client
		release, ok := d.borrowLDAPClient(ldapClientCandidate{fqdn: "dc.test", client: client})
		if !ok {
			t.Fatal("current client could not be borrowed")
		}
		cause := &net.OpError{Op: "close", Net: "tcp", Err: net.ErrClosed}
		dnsCalls, krbCalls := 0, 0
		fail := true
		d.dnsResolverSvc = domainCloseFunc(func() error {
			dnsCalls++
			if fail {
				return cause
			}
			return nil
		})
		d.krbProxySvc = domainCloseFunc(func() error { krbCalls++; return nil })
		for range 2 {
			err := d.Close()
			if !errors.Is(err, cause) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("retry lost child or LDAP deadline identity", err)
			}
			if d.dnsResolverSvc == nil || d.krbProxySvc != nil {
				t.Fatal("retry discarded failed child or retained successful child")
			}
			if err := d.machineService.ValidateMachineConfig(d.machineConfig(), ""); err != nil {
				t.Fatal("failed drain released credentials", err)
			}
		}
		release()
		if err := d.Close(); !errors.Is(err, cause) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("released LDAP drain retained a stale error", err)
		}
		fail = false
		if err := d.Close(); err != nil || dnsCalls != 4 || krbCalls != 1 {
			t.Fatal("persistent child did not remain retryable", err, dnsCalls, krbCalls)
		}
	})
}

type domainCloseFunc func() error

func (close domainCloseFunc) Close() error { return close() }

func TestDomainCloseSerializesSharedViewsAndPreservesCauses(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	entered, released := make(chan struct{}), make(chan struct{})
	dnsCause := &net.OpError{Op: "close", Net: "tcp", Err: net.ErrClosed}
	krbCause := context.DeadlineExceeded
	dnsCalls, krbCalls := 0, 0
	d.dnsResolverSvc = domainCloseFunc(func() error {
		dnsCalls++
		d.mu.Lock()
		if len(d.dcClients) != 0 {
			t.Error("drain callback observed unexpected LDAP admission")
		}
		d.mu.Unlock()
		if dnsErr := d.EnsureDNS(t.Context()); !errors.Is(dnsErr, ErrStopped) {
			t.Error("drain callback could restart DNS", dnsErr)
		}
		if dnsCalls == 1 {
			close(entered)
			<-released
			return dnsCause
		}
		return nil
	})
	d.krbProxySvc = domainCloseFunc(func() error {
		krbCalls++
		if validationErr := d.machineService.ValidateMachineConfig(d.machineConfig(), ""); validationErr != nil {
			t.Error("child drain lost its credential owner", validationErr)
		}
		if krbErr := d.EnsureKRB(t.Context()); !errors.Is(krbErr, ErrStopped) {
			t.Error("drain callback could restart Kerberos", krbErr)
		}
		if krbCalls == 1 {
			return krbCause
		}
		return nil
	})
	first := make(chan error, 1)
	go func() { first <- d.Close() }()
	<-entered
	const callers = 8
	results := make(chan error, callers)
	started := make(chan struct{})
	for range callers {
		go func() {
			started <- struct{}{}
			results <- d.WithContext(t.Context()).Close()
		}()
	}
	for range callers {
		<-started
	}
	if dnsCalls != 1 || krbCalls != 0 {
		t.Fatal("concurrent Close attempts overlapped", dnsCalls, krbCalls)
	}
	close(released)
	err = <-first
	var typed *net.OpError
	if !errors.Is(err, dnsCause) || !errors.Is(err, krbCause) || !errors.As(err, &typed) || typed != dnsCause {
		t.Fatal("independent typed shutdown causes were lost", err)
	}
	for range callers {
		if err := <-results; err != nil {
			t.Error("later Close did not rejoin children", err)
		}
	}
	if dnsCalls != 2 || krbCalls != 2 {
		t.Fatal("successful child drains were repeated", dnsCalls, krbCalls)
	}
	if err := d.machineService.ValidateMachineConfig(d.machineConfig(), ""); err == nil {
		t.Fatal("final Close retained owned credentials")
	}
}

type domainCheckedContext struct {
	context.Context
	checked chan struct{}
	once    sync.Once
}

func (ctx *domainCheckedContext) Err() error {
	err := ctx.Context.Err()
	ctx.once.Do(func() { close(ctx.checked) })
	return err
}

func TestDomainEnsureRechecksCancellationAfterStartupLock(t *testing.T) {
	for _, service := range []string{"dns", "kerberos"} {
		t.Run(service, func(t *testing.T) {
			d, err := newFailoverDomain()
			if err != nil {
				t.Fatal(err)
			}
			mu, ensure := &d.dnsEnsureMu, d.EnsureDNS
			if service == "kerberos" {
				mu, ensure = &d.krbEnsureMu, d.EnsureKRB
			}
			mu.Lock()
			ctx, cancel := context.WithCancel(t.Context())
			checked := &domainCheckedContext{Context: ctx, checked: make(chan struct{})}
			result := make(chan error, 1)
			go func() { result <- ensure(checked) }()
			<-checked.checked
			cancel()
			mu.Unlock()
			if err := <-result; !errors.Is(err, context.Canceled) {
				t.Fatal("canceled waiter admitted infrastructure startup", err)
			}
			if d.dnsResolverSvc != nil || d.krbProxySvc != nil {
				t.Fatal("canceled waiter created a listener")
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDomainCloseJoinsInFlightInfrastructurePublication(t *testing.T) {
	for _, service := range []string{"dns", "kerberos"} {
		t.Run(service, func(t *testing.T) {
			d, err := newFailoverDomain()
			if err != nil {
				t.Fatal(err)
			}
			mu, owner := &d.dnsEnsureMu, &d.dnsResolverSvc
			if service == "kerberos" {
				mu, owner = &d.krbEnsureMu, &d.krbProxySvc
			}
			mu.Lock()
			result := make(chan error, 1)
			go func() { result <- d.Close() }()
			<-d.stopCh
			select {
			case err := <-result:
				t.Fatal("Close missed admitted infrastructure startup", err)
			default:
			}
			calls := 0
			*owner = domainCloseFunc(func() error { calls++; return nil })
			mu.Unlock()
			if err := <-result; err != nil || calls != 1 || *owner != nil {
				t.Fatal("late child owner was not joined", err, calls)
			}
		})
	}
}

func TestDomainClosePreservesBorrowedCredentialsAfterChildRetry(t *testing.T) {
	owner, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := owner.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	cfg := owner.cfg
	cfg.MachineService = owner.machineService
	d, err := New(nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	d.dnsResolverSvc = domainCloseFunc(func() error {
		calls++
		if calls == 1 {
			return context.DeadlineExceeded
		}
		return nil
	})
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := d.Close(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("borrowed domain hid child failure", err)
	}
	if err := d.Close(); err != nil {
		t.Fatal("borrowed domain failed to rejoin child", err)
	}
	if calls != 2 {
		t.Fatal("child was not retried exactly once", calls)
	}
	if err := owner.machineService.ValidateMachineConfig(owner.machineConfig(), ""); err != nil {
		t.Fatal("borrowed domain stopped injected credentials", err)
	}
}

type domainDrainConn struct {
	net.Conn
	entered  chan struct{}
	released chan struct{}
	once     sync.Once
	err      error
}

func (conn *domainDrainConn) Close() error {
	conn.once.Do(func() {
		close(conn.entered)
		<-conn.released
		conn.err = conn.Conn.Close()
	})
	return conn.err
}

type domainDrainDialer struct {
	ldapclient.ContextDialer
	entered  chan struct{}
	released chan struct{}
}

func (dialer domainDrainDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := dialer.ContextDialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &domainDrainConn{Conn: conn, entered: dialer.entered, released: dialer.released}, nil
}

func TestDomainCloseRetainsPhysicalLDAPRetirement(t *testing.T) {
	for _, path := range []string{"candidate", "snapshot", "last-borrower"} {
		t.Run(path, func(t *testing.T) {
			server := ldaptest.Start(nil, t, "drain.test", func(packet *ber.Packet) []byte {
				return ldaptest.Result(packet, ldap.ApplicationBindResponse, ldap.LDAPResultSuccess)
			})
			entered, released := make(chan struct{}), make(chan struct{})
			var release sync.Once
			unblock := func() { release.Do(func() { close(released) }) }
			t.Cleanup(unblock)
			client, err := ldapclient.NewADClientContext(t.Context(), nil, ldapclient.Config{
				Server: server.URL, Trust: server.Trust, Isolated: true, AllowAnonymousRootBind: true,
				Dialer: domainDrainDialer{ContextDialer: server, entered: entered, released: released},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { unblock(); client.Close() })
			d, err := newFailoverDomain()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				unblock()
				if err := d.Close(); err != nil {
					t.Error(err)
				}
			})
			d.cfg.ServiceLimits.ShutdownTimeout = 20 * time.Millisecond
			d.dcClients["drain.test"] = client
			candidate := ldapClientCandidate{fqdn: "drain.test", client: client}
			retire := func() { d.retireLDAPCandidate(candidate) }
			switch path {
			case "candidate":
			case "snapshot":
				retire = func() { d.reconcileLDAPSnapshot(dcrouter.TopologySnapshot{Generation: 1}) }
			case "last-borrower":
				releaseBorrow, ok := d.borrowLDAPClient(candidate)
				if !ok {
					t.Fatal("could not borrow current client")
				}
				d.retireLDAPCandidate(candidate)
				retire = releaseBorrow
			}
			retired := make(chan struct{})
			go func() { defer close(retired); retire() }()
			t.Cleanup(func() { unblock(); <-retired })
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("physical LDAP close was not reached")
			}
			if err := d.Close(); err == nil {
				t.Error("domain hid an unfinished physical LDAP close")
			}
			d.mu.RLock()
			tracked := d.ldapRetired[client]
			d.mu.RUnlock()
			if !tracked {
				t.Error("physical LDAP close stopped being tracked before completion")
			}
			if err := d.machineService.ValidateMachineConfig(d.machineConfig(), ""); err != nil {
				t.Error("credentials released during physical LDAP close", err)
			}
			unblock()
			<-retired
			if err := d.Close(); err != nil {
				t.Fatal("physical LDAP close did not rejoin", err)
			}
			if err := d.machineService.ValidateMachineConfig(d.machineConfig(), ""); err == nil {
				t.Fatal("joined LDAP close retained owned credentials")
			}
		})
	}
}

func domainDrainAddress(t *testing.T) netip.AddrPort {
	t.Helper()
	tcp, udp := nettest.ListenPair(t)
	if tcp == nil || udp == nil {
		t.Fatal("paired transport reservation returned a nil socket")
	}
	address := netip.MustParseAddrPort(tcp.Addr().String())
	if err := tcp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := udp.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

func domainDrainRequest(t *testing.T, transport string, address netip.AddrPort, frameBytes int, entered <-chan struct{}) {
	t.Helper()
	if transport == "legacy" {
		transport = "udp"
	}
	conn, err := net.DialTimeout(transport, address.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	packet := []byte{1}
	if transport == "tcp" {
		packet = make([]byte, frameBytes+1)
		packet[frameBytes-1], packet[frameBytes] = 1, 1
	}
	if n, err := conn.Write(packet); n != len(packet) || err != nil {
		t.Fatal("request did not reach private adapter", n, err)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("private adapter did not admit request")
	}
}
