package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/discovery"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/ldap/v3"
)

type capabilityResolver struct {
	a, b  *capabilityPeer
	calls atomic.Int32
}

func (resolver *capabilityResolver) LookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	resolver.calls.Add(1)
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if name != "_ldap._tcp.dc._msdcs.example.test" {
		return "", nil, fmt.Errorf("unexpected synthetic discovery question %s", name)
	}
	return name, []*net.SRV{
		{Target: resolver.b.host + ".", Port: resolver.b.endpoint.Port},
		{Target: resolver.a.host + ".", Port: resolver.a.endpoint.Port, Priority: 1},
	}, nil
}

func (resolver *capabilityResolver) LookupHost(ctx context.Context, name string) ([]string, error) {
	resolver.calls.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, peer := range []*capabilityPeer{resolver.a, resolver.b} {
		if strings.TrimSuffix(name, ".") == peer.host {
			return []string{peer.endpoint.Addresses[0].String()}, nil
		}
	}
	return nil, fmt.Errorf("unqualified synthetic discovery target %s", name)
}

func (*capabilityResolver) Invalidate(string) {}

type capabilityTraces struct {
	mu     sync.Mutex
	events []observe.TraceEvent
}

func (traces *capabilityTraces) hook(_ context.Context, event observe.TraceEvent) {
	traces.mu.Lock()
	defer traces.mu.Unlock()
	traces.events = append(traces.events, event)
}

func closeCapabilityClient(t *testing.T, client *adclient.Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

func capabilityWait(t *testing.T, ready <-chan struct{}) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("synthetic request did not reach its deterministic barrier")
	}
}

func capabilityRoot() *ldap.SearchRequest {
	return ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2, 0, false,
		"(objectClass=*)", []string{"defaultNamingContext", "dnsHostName", "dsServiceName", "highestCommittedUSN"}, nil)
}

func capabilityCollection(filter string) *ldap.SearchRequest {
	return ldap.NewSearchRequest(capabilityBase, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, []string{"objectGUID;binary"}, []ldap.Control{ldap.NewControlString("1.2.840.113556.1.4.417", true, "")})
}

func checkCapabilityInventory(t *testing.T, rows []adldap.Entry, host string) {
	t.Helper()
	if len(rows) != capabilityEntries {
		t.Fatal("collection returned an incomplete inventory", len(rows))
	}
	for index, row := range rows {
		want := []byte{0, 0xff, byte(index >> 8), byte(index)}
		if row.DN != fmt.Sprintf("CN=%s-%d,%s", host, index, capabilityBase) ||
			len(row.Attributes) != 1 || row.Attributes[0].Name != "objectGUID;binary" ||
			len(row.Attributes[0].Values) != 1 || !bytes.Equal(row.Attributes[0].Values[0], want) {
			t.Fatal("controller identity, attribute option or binary value changed", index)
		}
	}
}

func TestPublicReadCapabilitiesTogether(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			t.Parallel()
			broker := newCapabilityBroker(t)
			a, b := newCapabilityPeer(t, "a", protection), newCapabilityPeer(t, "b", protection)
			resolver := &capabilityResolver{a: a, b: b}
			traces := &capabilityTraces{}
			hooks := observe.Hooks{Trace: traces.hook}
			locator, err := discovery.New(discovery.Options{Domain: "example.test", Resolver: resolver, Hooks: hooks})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if closeErr := locator.Close(context.Background()); closeErr != nil {
					t.Error(closeErr)
				}
			})
			trust, err := adclient.NewTrustFromPEM(adclient.TrustPolicy{}, append(append([]byte(nil), a.cert...), b.cert...))
			if err != nil {
				t.Fatal(err)
			}
			ordinary, err := adclient.New(adclient.Options{
				Locator: locator, Authentication: broker, Realm: "EXAMPLE.TEST",
				Principal: "collector@EXAMPLE.TEST", Protection: protection, Trust: trust, Hooks: hooks,
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					for _, peer := range []*capabilityPeer{a, b} {
						if address == net.JoinHostPort(peer.endpoint.Addresses[0].String(), strconv.Itoa(int(peer.endpoint.Port))) {
							return peer.dial(ctx, network, address)
						}
					}
					return nil, fmt.Errorf("SDK broadened the synthetic endpoint pool: %s", address)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closeCapabilityClient(t, ordinary) })
			profile := adclient.ReadProfile{
				PageSize: 600, MaxEntries: 2000, MaxAttributes: 8,
				MaxValues: 4000, MaxBytes: 8 << 20, MaxFrameBytes: 2 << 20, OperationTimeout: 30 * time.Second,
			}
			bulk, err := ordinary.WithReadProfile(profile)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closeCapabilityClient(t, bulk) })
			pinned, err := bulk.Pin(adclient.PinOptions{Endpoint: a.endpoint})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closeCapabilityClient(t, pinned) })
			profile.MaxEntries = 1
			target, ok := pinned.PinnedEndpoint()
			if !ok || !reflect.DeepEqual(target, a.endpoint) || pinned.ReadProfile() != bulk.ReadProfile() ||
				bulk.ReadProfile().MaxEntries != 2000 || ordinary.ReadProfile() != adclient.DefaultReadProfile() ||
				ordinary.Credentials() != nil || bulk.Credentials() != nil || pinned.Credentials() != nil {
				t.Fatal("composition mutated profiles, target or credential ownership")
			}
			if ordinary.DiscoveryInventory().LDAP.Discovered || resolver.calls.Load()+broker.acquired.Load()+a.dials.Load()+b.dials.Load() != 0 {
				t.Fatal("construction or inventory inspection initiated work")
			}
			readRoot := func(client *adclient.Client, host string, source adclient.EndpointSource) adclient.EndpointProvenance {
				t.Helper()
				before := broker.acquired.Load()
				rows, receipt, searchErr := client.SearchWithProvenance(t.Context(), capabilityRoot(), adclient.SearchOptions{})
				if searchErr != nil || len(rows) != 1 || receipt.Source != source || receipt.Endpoint.Hostname != host ||
					receipt.ConnectionID == 0 || broker.acquired.Load() != before+1 {
					t.Fatal("protected root read lost admission or target provenance", rows, receipt, searchErr)
				}
				value, valueErr := directory.SingleValue(&rows[0], "dnsHostName")
				if valueErr != nil || value != host {
					t.Fatal("protected directory metadata does not match selected fixture", value, valueErr)
				}
				return receipt
			}
			ordinaryReceipt := readRoot(ordinary, b.host, adclient.EndpointDiscovered)
			readRoot(ordinary, b.host, adclient.EndpointDiscovered)
			readRoot(bulk, b.host, adclient.EndpointDiscovered)
			pinReceipt := readRoot(pinned, a.host, adclient.EndpointExplicit)
			if b.dials.Load() != 2 || a.dials.Load() != 1 || len(ordinary.DiscoveryInventory().LDAP.Candidates) != 2 {
				t.Fatal("session lanes or shared discovered inventory are not independent")
			}
			checkCapabilityMetadata(t, pinned, a, pinReceipt)
			checkCapabilityTargetAdmission(t, ordinary, broker, b)
			beforeDiscovery := resolver.calls.Load()
			request := capabilityCollection("(objectClass=*)")
			expected := *request
			expected.Attributes = append([]string(nil), request.Attributes...)
			expected.Controls = []ldap.Control{ldap.NewControlString("1.2.840.113556.1.4.417", true, "")}
			rows, receipt, err := pinned.SearchWithProvenance(t.Context(), request, adclient.SearchOptions{})
			if err != nil || receipt.ConnectionID != pinReceipt.ConnectionID || receipt.DialAddress != pinReceipt.DialAddress ||
				resolver.calls.Load() != beforeDiscovery || !reflect.DeepEqual(*request, expected) || a.controls.Load() != 2 {
				t.Fatal("pinned complete collection changed routing, paging controls or request", receipt, err)
			}
			checkCapabilityInventory(t, rows, a.host)
			rows, err = bulk.Search(t.Context(), capabilityCollection("(objectClass=*)"))
			if err != nil {
				t.Fatal(err)
			}
			checkCapabilityInventory(t, rows, b.host)

			checkCapabilityCancellation(t, broker, ordinary, bulk, b, ordinaryReceipt, readRoot)
			checkCapabilityGeneration(t, broker, ordinary, pinned, a, pinReceipt, readRoot)
			checkCapabilityCapacity(t, ordinary, a)

			closeCapabilityClient(t, pinned)
			closeCapabilityClient(t, bulk)
			if locator.Inventory().Closed || broker.validity.Err() != nil {
				t.Fatal("closing borrowing lanes destroyed shared owners")
			}
			readRoot(ordinary, b.host, adclient.EndpointDiscovered)
			survivor, err := ordinary.WithReadProfile(adclient.ReadProfile{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closeCapabilityClient(t, survivor) })
			survivorReceipt := readRoot(survivor, b.host, adclient.EndpointDiscovered)
			closeCapabilityClient(t, ordinary)
			if receipt := readRoot(survivor, b.host, adclient.EndpointDiscovered); receipt.ConnectionID != survivorReceipt.ConnectionID {
				t.Fatal("closing the parent invalidated an independently borrowed session")
			}
			closeCapabilityClient(t, survivor)
			if broker.granted.Load() != broker.released.Load() || broker.duplicate.Load() != 0 ||
				broker.created.Load() != broker.deleted.Load() || locator.Inventory().Closed || broker.validity.Err() != nil {
				t.Fatal("borrowed grants, contexts or infrastructure leaked")
			}
			if protection == "tls" && broker.verified.Load() != broker.created.Load() ||
				protection == "gss_seal" && broker.sealed.Load() != broker.created.Load() {
				t.Fatal("combined fixture bypassed verified TLS or sealed negotiation")
			}
			checkCapabilityTraces(t, traces, a.searches.Load()+b.searches.Load())
		})
	}
}

type capabilityRootReader func(*adclient.Client, string, adclient.EndpointSource) adclient.EndpointProvenance

func checkCapabilityMetadata(t *testing.T, client *adclient.Client, peer *capabilityPeer, prior adclient.EndpointProvenance) {
	t.Helper()
	rows, root, err := client.SearchWithProvenance(t.Context(), capabilityRoot(), adclient.SearchOptions{})
	if err != nil || len(rows) != 1 || root.ConnectionID != prior.ConnectionID {
		t.Fatal("pinned metadata root lost its connection receipt", rows, root, err)
	}
	settings, err := directory.SingleValue(&rows[0], "dsServiceName")
	if err != nil || settings != peer.settingsDN() {
		t.Fatal("protected NTDS settings reference lost", settings, err)
	}
	usn, err := directory.SingleValue(&rows[0], "highestCommittedUSN")
	if err != nil || usn != "12345" {
		t.Fatal("protected checkpoint USN lost", usn, err)
	}
	request := ldap.NewSearchRequest(settings, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2, 0, false,
		"(objectClass=*)", []string{"invocationId"}, nil)
	rows, receipt, err := client.SearchWithProvenance(t.Context(), request, adclient.SearchOptions{})
	if err != nil || len(rows) != 1 || receipt.ConnectionID != root.ConnectionID || receipt.DialAddress != root.DialAddress ||
		len(rows[0].Attributes) != 1 || len(rows[0].Attributes[0].Values) != 1 ||
		!bytes.Equal(rows[0].Attributes[0].Values[0], peer.invocationID()) {
		t.Fatal("pinned checkpoint lookup switched target or corrupted invocation bytes", receipt, err)
	}
}

func checkCapabilityTargetAdmission(t *testing.T, parent *adclient.Client, broker *capabilityBroker, peer *capabilityPeer) {
	t.Helper()
	denied, err := parent.Pin(adclient.PinOptions{Endpoint: peer.endpoint})
	if err != nil {
		t.Fatal(err)
	}
	defer closeCapabilityClient(t, denied)
	beforeDials, beforeContexts := peer.dials.Load(), broker.created.Load()
	if rows, err := denied.Search(t.Context(), capabilityRoot()); rows != nil || !errors.Is(err, errCapabilityTarget) ||
		peer.dials.Load() != beforeDials || broker.created.Load() != beforeContexts {
		t.Fatal("explicit target authorization occurred after network/authentication work", rows, err)
	}
}

func checkCapabilityCancellation(t *testing.T, broker *capabilityBroker, ordinary, bulk *adclient.Client, peer *capabilityPeer,
	prior adclient.EndpointProvenance, readRoot capabilityRootReader,
) {
	t.Helper()
	block := peer.block("(scenario=cancel)")
	defer close(block.release)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type outcome struct {
		rows []adldap.Entry
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		rows, err := bulk.Search(ctx, capabilityCollection("(scenario=cancel)"))
		done <- outcome{rows, err}
	}()
	capabilityWait(t, block.entered)
	if receipt := readRoot(ordinary, peer.host, adclient.EndpointDiscovered); receipt.ConnectionID != prior.ConnectionID {
		t.Fatal("stalled bulk queue blocked/replaced the interactive session")
	}
	cancel()
	select {
	case result := <-done:
		if result.rows != nil || !errors.Is(result.err, context.Canceled) {
			t.Fatal("cancellation published partial inventory or lost its cause", result.rows, result.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled bulk read did not drain")
	}
	if broker.validity.Err() != nil {
		t.Fatal("caller cancellation invalidated borrowed credentials")
	}
}

func checkCapabilityGeneration(t *testing.T, broker *capabilityBroker, parent, pinned *adclient.Client, peer *capabilityPeer,
	prior adclient.EndpointProvenance, readRoot capabilityRootReader,
) {
	t.Helper()
	broker.lock()
	before := peer.dials.Load()
	if rows, err := pinned.Search(t.Context(), capabilityRoot()); rows != nil || !errors.Is(err, errCapabilityLocked) ||
		peer.dials.Load() != before {
		t.Fatal("idle revoked generation reused its warm session", rows, err)
	}
	broker.recover()
	current := readRoot(pinned, peer.host, adclient.EndpointExplicit)
	if current.ConnectionID == prior.ConnectionID || current.DialAddress != prior.DialAddress {
		t.Fatal("idle generation recovery reused a stale session or switched the pinned address", current, prior)
	}
	block := peer.block("(scenario=revoke)")
	defer close(block.release)
	done := make(chan error, 1)
	go func() {
		rows, _, err := pinned.SearchWithProvenance(t.Context(), capabilityCollection("(scenario=revoke)"), adclient.SearchOptions{})
		if rows != nil {
			err = errors.Join(err, errors.New("revocation published directory rows"))
		}
		done <- err
	}()
	capabilityWait(t, block.entered)
	broker.lock()
	select {
	case err := <-done:
		if !errors.Is(err, adclient.ErrAuthenticationInvalidated) || !errors.Is(err, errCapabilityLocked) ||
			!errors.Is(err, adclient.ErrPinnedFailed) {
			t.Fatal("generation invalidation lost original admission cause", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("generation invalidation did not drain")
	}
	before = peer.dials.Load()
	if rows, err := pinned.Search(t.Context(), capabilityRoot()); err == nil || rows != nil ||
		!errors.Is(err, errCapabilityLocked) || peer.dials.Load() != before {
		t.Fatal("locked admission reused a warm session or performed network work", err)
	}
	broker.recover()
	if _, err := pinned.Search(t.Context(), capabilityRoot()); !errors.Is(err, adclient.ErrPinnedFailed) || peer.dials.Load() != before {
		t.Fatal("generation recovery silently restarted an interrupted collection", err)
	}
	profile := pinned.ReadProfile()
	restarted, err := parent.Pin(adclient.PinOptions{Endpoint: peer.endpoint, ReadProfile: &profile})
	if err != nil {
		t.Fatal(err)
	}
	defer closeCapabilityClient(t, restarted)
	current = readRoot(restarted, peer.host, adclient.EndpointExplicit)
	if current.DialAddress != prior.DialAddress || peer.dials.Load() != before+1 {
		t.Fatal("explicit restart did not use the application-selected target", current)
	}
}

func checkCapabilityCapacity(t *testing.T, parent *adclient.Client, peer *capabilityPeer) {
	t.Helper()
	profile := adclient.ReadProfile{MaxEntries: 1}
	limited, err := parent.Pin(adclient.PinOptions{Endpoint: peer.endpoint, ReadProfile: &profile})
	if err != nil {
		t.Fatal(err)
	}
	defer closeCapabilityClient(t, limited)
	if rows, err := limited.Search(t.Context(), capabilityCollection("(objectClass=*)")); rows != nil ||
		!errors.Is(err, adldap.ErrCapacity) || !errors.Is(err, adclient.ErrPinnedFailed) {
		t.Fatal("a complete-read capacity violation became a successful subset", rows, err)
	}
	before := peer.searches.Load()
	if _, err := limited.Search(t.Context(), capabilityRoot()); !errors.Is(err, adclient.ErrPinnedFailed) || peer.searches.Load() != before {
		t.Fatal("failed pinned collection replayed or silently reconnected", err)
	}
}

func checkCapabilityTraces(t *testing.T, traces *capabilityTraces, searches int32) {
	t.Helper()
	traces.mu.Lock()
	defer traces.mu.Unlock()
	started := make(map[observe.ScopeID]observe.TraceEvent)
	finished := make(map[observe.ScopeID]bool)
	var attempts int32
	for _, event := range traces.events {
		if event.ID == 0 {
			t.Fatal("uncorrelated combined observation")
		}
		if event.Phase != observe.TraceStarted {
			if _, exists := started[event.ID]; !exists || finished[event.ID] {
				t.Fatal("combined scope completion is unpaired or duplicated")
			}
			finished[event.ID] = true
			continue
		}
		if _, duplicate := started[event.ID]; duplicate {
			t.Fatal("parent/leaf forwarding duplicated a started scope")
		}
		started[event.ID] = event
		if event.Kind == observe.ExchangeTrace && event.Protocol == "ldap" && event.Operation == "search" {
			attempts++
		}
	}
	if len(started) != len(finished) || attempts != searches {
		t.Fatal("unpaired scopes or manufactured/missing LDAP wire attempts", len(started), len(finished), attempts, searches)
	}
}
