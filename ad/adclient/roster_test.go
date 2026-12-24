package adclient_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/adtest"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/discovery"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestSearcherFromQuerierWithSearchViewPreservesSingleNamingContextAndSDFlags(t *testing.T) {
	t.Parallel()

	const domainScopeOID = "1.2.840.113556.1.4.1339"
	owner, _ := secdesc.ParseSID("S-1-5-32-544")
	sdWire, err := secdesc.Encode(secdesc.SecurityDescriptor{
		Control: secdesc.ControlSelfRelative,
		Owner:   &owner,
	})
	if err != nil {
		t.Fatal(err)
	}

	var sawDomainScope, sawSDFlags atomic.Bool
	srv := adtest.New(t, adtest.Options{
		DNSNames: []string{"dc01.example.test"},
		StartTLS: true,
		RootDSE: ptrEntry(adtest.NewEntry("", map[string][]string{
			schema.RootDSEDefaultNamingContext: {"DC=example,DC=test"},
			schema.RootDSEDNSHostName:          {"dc01.example.test"},
		})),
		SearchHandler: func(_ context.Context, req adtest.SearchQuery) adtest.SearchReply {
			for _, ctrl := range req.Controls {
				if ctrl.OID == domainScopeOID && ctrl.Criticality {
					sawDomainScope.Store(true)
				}
				if flags, ok := adldap.DecodeSDFlagsControl(ctrl); ok && flags == 0x07 {
					sawSDFlags.Store(true)
				}
			}
			return adtest.SearchReply{
				Entries: []adldap.Entry{{
					DN: req.BaseDN,
					Attributes: []adldap.Attribute{
						{Name: "nTSecurityDescriptor", Values: [][]byte{sdWire}},
					},
				}},
			}
		},
	})

	validity, cancel := context.WithCancel(t.Context())
	defer cancel()
	auth, err := adtest.NewAuthenticator(validity, "alice@EXAMPLE.TEST", "EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}

	ep := adclient.Endpoint{
		Hostname:  "dc01.example.test",
		Port:      389,
		Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}
	client, err := adclient.New(adclient.Options{
		Endpoint:       &ep,
		Authentication: auth,
		Realm:          "EXAMPLE.TEST",
		BaseDN:         "DC=example,DC=test",
		Trust:          srv.Trust(),
		Protection:     "tls",
		DialContext:    srv.DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close(t.Context()) }()

	view := client.WithSearchOptions(adclient.SearchOptions{SingleNamingContext: true})
	sd, err := directory.ReadSecurityDescriptor(
		t.Context(),
		directory.SearcherFromQuerier(view),
		"CN=Target,DC=example,DC=test",
		0x07,
	)
	if err != nil {
		t.Fatalf("ReadSecurityDescriptor via SearcherFromQuerier(SearchView): %v", err)
	}
	if sd.Owner == nil || sd.Owner.String() != "S-1-5-32-544" {
		t.Fatalf("unexpected SD: %+v", sd)
	}
	if !sawDomainScope.Load() || !sawSDFlags.Load() {
		t.Fatalf("controls not preserved: domainScope=%v sdFlags=%v", sawDomainScope.Load(), sawSDFlags.Load())
	}
}

func TestReplicaRosterAndReconciliation(t *testing.T) {
	t.Parallel()

	roster, err := adclient.ParseReplicaRoster([]adclient.ReplicaEntry{
		{FQDN: "DC02.EXAMPLE.TEST.", Role: adclient.ReplicaRoleRODC},
		{FQDN: "dc01.example.test", Role: adclient.ReplicaRoleWritable},
	})
	if err != nil {
		t.Fatalf("ParseReplicaRoster: %v", err)
	}
	if len(roster) != 2 || roster[0].FQDN != "dc01.example.test" || roster[1].FQDN != "dc02.example.test" {
		t.Fatalf("unexpected canonical roster: %+v", roster)
	}
	if _, parseErr := adclient.ParseReplicaRoster([]adclient.ReplicaEntry{{FQDN: "198.51.100.1", Role: adclient.ReplicaRoleWritable}}); parseErr == nil {
		t.Fatal("IP address accepted in roster")
	}
	if _, parseErr := adclient.ParseReplicaRoster([]adclient.ReplicaEntry{
		{FQDN: "dc01.example.test", Role: adclient.ReplicaRoleWritable},
		{FQDN: "DC01.example.test", Role: adclient.ReplicaRoleWritable},
	}); parseErr == nil {
		t.Fatal("duplicate FQDN accepted in roster")
	}

	inv := discovery.Inventory{
		Domain: "example.test",
		LDAP: discovery.ServiceInventory{
			Discovered: true,
			Candidates: []discovery.Endpoint{
				{FQDN: "dc01.example.test", Port: 389, Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.10")}},
				{FQDN: "dc02.example.test", Port: 389, Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.11")}},
			},
		},
	}
	dirDCs := []directory.DomainController{
		{DNSHostName: "dc01.example.test", Site: "HQ", IsWritable: true},
		{DNSHostName: "dc02.example.test", Site: "Branch", IsRODC: true},
	}
	fromDir, err := adclient.RosterFromDomainControllers(dirDCs)
	if err != nil || !reflect.DeepEqual(fromDir, roster) {
		t.Fatalf("RosterFromDomainControllers = (%+v, %v), want %+v", fromDir, err, roster)
	}

	rec, err := adclient.ReconcileReplicaRoster(roster, inv, dirDCs)
	if err != nil || !rec.Complete || len(rec.Controllers) != 2 || rec.Controllers[0].DirectorySite != "HQ" {
		t.Fatalf("expected complete reconciliation, got (%+v, %v)", rec, err)
	}

	// Missing, extra, and role mismatch cases.
	invDrift := discovery.Inventory{
		LDAP: discovery.ServiceInventory{
			Discovered: true,
			Candidates: []discovery.Endpoint{
				{FQDN: "dc01.example.test", Port: 389, Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.10")}},
				{FQDN: "dc99.example.test", Port: 389, Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.99")}},
			},
		},
	}
	dirDrift := []directory.DomainController{
		{DNSHostName: "dc01.example.test", IsRODC: true}, // role mismatch
		{DNSHostName: "dc88.example.test", IsWritable: true},
	}
	recDrift, err := adclient.ReconcileReplicaRoster(roster, invDrift, dirDrift)
	if err != nil {
		t.Fatalf("ReconcileReplicaRoster drift: %v", err)
	}
	if recDrift.Complete ||
		!reflect.DeepEqual(recDrift.MissingInDiscovery, []string{"dc02.example.test"}) ||
		!reflect.DeepEqual(recDrift.ExtraInDiscovery, []string{"dc99.example.test"}) ||
		!reflect.DeepEqual(recDrift.MissingInDirectory, []string{"dc02.example.test"}) ||
		!reflect.DeepEqual(recDrift.ExtraInDirectory, []string{"dc88.example.test"}) ||
		!reflect.DeepEqual(recDrift.RoleMismatches, []string{"dc01.example.test"}) {
		t.Fatalf("unexpected drift reconciliation: %+v", recDrift)
	}

	if _, roleErr := adclient.RosterFromDomainControllers([]directory.DomainController{
		{DNSHostName: "dc01.example.test"}, // neither writable nor RODC
	}); !errors.Is(roleErr, adclient.ErrInvalidEndpoint) {
		t.Fatalf("unknown DC role err = %v, want ErrInvalidEndpoint", roleErr)
	}

	// Port == 0 in discovery must not mark reconciliation Complete.
	invZeroPort := discovery.Inventory{
		LDAP: discovery.ServiceInventory{
			Discovered: true,
			Candidates: []discovery.Endpoint{
				{FQDN: "dc01.example.test", Port: 0, Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.10")}},
				{FQDN: "dc02.example.test", Port: 389, Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.11")}},
			},
		},
	}
	recZeroPort, err := adclient.ReconcileReplicaRoster(roster, invZeroPort, dirDCs)
	if err != nil || recZeroPort.Complete || !reflect.DeepEqual(recZeroPort.MissingInDiscovery, []string{"dc01.example.test"}) {
		t.Fatalf("zero port reconciliation = (%+v, %v), want Complete=false MissingInDiscovery=[dc01.example.test]", recZeroPort, err)
	}
}

func TestEndpointLockerHonorsContextCancellation(t *testing.T) {
	t.Parallel()

	var locker adclient.EndpointLocker
	ep := adclient.Endpoint{Hostname: "dc01.example.test", Port: 389}
	unlock := locker.Lock(ep)
	defer unlock()

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := locker.LockContext(ctx, ep); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("LockContext while held err = %v, want context.DeadlineExceeded", err)
	}
}

func TestFanOutBoundedConcurrencyAndPerEndpointSerialization(t *testing.T) {
	t.Parallel()

	ep1 := adclient.Endpoint{Hostname: "dc01.example.test", Port: 389}
	ep2 := adclient.Endpoint{Hostname: "dc02.example.test", Port: 389}
	endpoints := []adclient.Endpoint{ep1, ep2, ep1, ep2}

	var activeTotal, maxActiveTotal atomic.Int32
	var activeEP1, maxActiveEP1 atomic.Int32

	results, err := adclient.FanOut(t.Context(), endpoints, adclient.FanOutOptions{
		Workers:              2,
		PerEndpointTimeout:   2 * time.Second,
		SerializePerEndpoint: true,
	}, func(_ context.Context, ep adclient.Endpoint) (string, error) {
		cur := activeTotal.Add(1)
		for {
			prev := maxActiveTotal.Load()
			if cur <= prev || maxActiveTotal.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer activeTotal.Add(-1)

		if ep.Hostname == ep1.Hostname {
			c1 := activeEP1.Add(1)
			for {
				prev := maxActiveEP1.Load()
				if c1 <= prev || maxActiveEP1.CompareAndSwap(prev, c1) {
					break
				}
			}
			defer activeEP1.Add(-1)
		}
		time.Sleep(15 * time.Millisecond)
		return ep.Hostname, nil
	})
	if err != nil {
		t.Fatalf("FanOut: %v", err)
	}
	if len(results) != 4 || results[0].Value != ep1.Hostname || results[1].Value != ep2.Hostname {
		t.Fatalf("unexpected results: %+v", results)
	}
	if maxActiveTotal.Load() > 2 {
		t.Fatalf("exceeded Workers=2: maxActiveTotal=%d", maxActiveTotal.Load())
	}
	if maxActiveEP1.Load() > 1 {
		t.Fatalf("SerializePerEndpoint violated: maxActiveEP1=%d", maxActiveEP1.Load())
	}

	// Per-endpoint timeout is enforced.
	timeoutRes, err := adclient.FanOut(t.Context(), []adclient.Endpoint{ep1}, adclient.FanOutOptions{
		Workers:            1,
		PerEndpointTimeout: 20 * time.Millisecond,
	}, func(ctx context.Context, _ adclient.Endpoint) (int, error) {
		<-ctx.Done()
		return 0, ctx.Err()
	})
	if err != nil {
		t.Fatalf("FanOut outer err = %v, want nil (only per-endpoint timeout)", err)
	}
	if len(timeoutRes) != 1 || !errors.Is(timeoutRes[0].Err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on item, got %+v", timeoutRes)
	}

	// Panic on one FanOut item must be isolated into results[i].Err and release the per-endpoint lock.
	var calls atomic.Int32
	panicRes, err := adclient.FanOut(t.Context(), []adclient.Endpoint{ep1, ep1}, adclient.FanOutOptions{
		Workers:              2,
		SerializePerEndpoint: true,
	}, func(_ context.Context, _ adclient.Endpoint) (string, error) {
		if calls.Add(1) == 1 {
			panic("boom")
		}
		return "recovered", nil
	})
	if err != nil || len(panicRes) != 2 {
		t.Fatalf("FanOut panic isolation = (%+v, %v)", panicRes, err)
	}
	if (panicRes[0].Err == nil) == (panicRes[1].Err == nil) {
		t.Fatalf("expected exactly one panicked item and one recovered item, got %+v", panicRes)
	}

	// Panicking probe in WaitForReplication is converted into a permanent error.
	repErr := adclient.WaitForReplication(t.Context(), []string{"dc01.example.test"}, time.Second, func(context.Context, string) error {
		panic("probe boom")
	})
	if repErr == nil {
		t.Fatal("expected error from panicking replication probe")
	}
}

type staticDiscoveryResolver struct {
	srvs  []*net.SRV
	hosts map[string][]string
}

func (r staticDiscoveryResolver) LookupSRV(_ context.Context, name string) (string, []*net.SRV, error) {
	return name, r.srvs, nil
}

func (r staticDiscoveryResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	if addrs, ok := r.hosts[key]; ok {
		return addrs, nil
	}
	return nil, errors.New("unknown host")
}

func (staticDiscoveryResolver) Invalidate(string) {}

func TestConnectPinnedFallsBackToFirstHealthyVerifiedDC(t *testing.T) {
	t.Parallel()

	goodSrv := adtest.New(t, adtest.Options{
		DNSNames: []string{"dc02.example.test"},
		StartTLS: true,
		RootDSE: ptrEntry(adtest.NewEntry("", map[string][]string{
			schema.RootDSEDefaultNamingContext: {"DC=example,DC=test"},
			schema.RootDSEDNSHostName:          {"dc02.example.test"},
		})),
	})

	resolver := staticDiscoveryResolver{
		srvs: []*net.SRV{
			{Target: "dc01.example.test.", Port: 389, Priority: 0, Weight: 100},
			{Target: "dc02.example.test.", Port: 389, Priority: 0, Weight: 100},
		},
		hosts: map[string][]string{
			"dc01.example.test": {"127.0.0.2"}, // refused / unreachable
			"dc02.example.test": {"127.0.0.1"}, // routed to goodSrv
		},
	}
	locator, err := discovery.New(discovery.Options{
		Domain:   "example.test",
		Resolver: resolver,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = locator.Close(t.Context()) }()

	validity, cancel := context.WithCancel(t.Context())
	defer cancel()
	auth, err := adtest.NewAuthenticator(validity, "alice@EXAMPLE.TEST", "EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}

	client, err := adclient.New(adclient.Options{
		Locator:        locator,
		Authentication: auth,
		Realm:          "EXAMPLE.TEST",
		BaseDN:         "DC=example,DC=test",
		Trust:          goodSrv.Trust(),
		Protection:     "tls",
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "127.0.0.2:") {
				return nil, errors.New("connection refused")
			}
			return goodSrv.DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close(t.Context()) }()

	pinned, meta, err := client.ConnectPinned(t.Context(), auth, adclient.ConnectPinnedOptions{
		PinEndpointOptions: adclient.PinEndpointOptions{
			ExpectedBaseDN: "DC=example,DC=test",
		},
		PerCandidateTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("ConnectPinned: %v", err)
	}
	defer func() { _ = pinned.Close(t.Context()) }()
	if meta.DNSHostName != "dc02.example.test" || meta.DefaultNamingContext != "DC=example,DC=test" {
		t.Fatalf("unexpected verified RootDSE from ConnectPinned: %+v", meta)
	}
}
