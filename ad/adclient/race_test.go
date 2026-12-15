package adclient_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/ldap/v3"
)

type raceResolver struct {
	mu      sync.Mutex
	targets []string
}

func (resolver *raceResolver) LookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	var records []*net.SRV
	for _, target := range resolver.targets {
		records = append(records, &net.SRV{Target: target + ".", Port: 1389})
	}
	return name, records, ctx.Err()
}

func (*raceResolver) LookupHost(ctx context.Context, name string) ([]string, error) {
	switch strings.TrimSuffix(name, ".") {
	case "dc1.example.test":
		return []string{"192.0.2.11"}, ctx.Err()
	case "dc2.example.test":
		return []string{"192.0.2.12"}, ctx.Err()
	default:
		return nil, fmt.Errorf("unexpected race hostname %q", name)
	}
}

type raceFixture struct {
	owner    *adclient.Client
	locator  *discovery.Locator
	resolver *raceResolver
	broker   *broker
	peers    []*brokerPeer
	wrap     func(string, net.Conn) net.Conn
}

func newRaceFixture(t *testing.T, protection string, base string) *raceFixture {
	t.Helper()
	return newRaceFixtureWithHooks(t, protection, base, observe.Hooks{})
}

func newRaceFixtureWithHooks(t *testing.T, protection string, base string, hooks observe.Hooks) *raceFixture {
	t.Helper()
	fixture := &raceFixture{broker: newBroker(t), resolver: &raceResolver{targets: []string{"dc1.example.test", "dc2.example.test"}}}
	fixture.broker.services = map[string]bool{"ldap/dc1.example.test@EXAMPLE.TEST": true, "ldap/dc2.example.test@EXAMPLE.TEST": true}
	var roots []byte
	for i := range 2 {
		peer := newNamedBrokerPeerTrust(t, protection, fmt.Sprintf("dc%d.example.test", i+1), fmt.Sprintf("192.0.2.%d:1389", i+11), false)
		fixture.peers = append(fixture.peers, peer)
		roots = append(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.certificate})...)
	}
	var trust *adclient.Trust
	var err error
	if protection == "tls" {
		trust, err = adclient.NewTrustFromPEM(adclient.TrustPolicy{}, roots)
		if err != nil {
			t.Fatal(err)
		}
	}
	fixture.locator, err = discovery.New(discovery.Options{Domain: "example.test", Resolver: fixture.resolver})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := fixture.locator.Close(context.Background()); closeErr != nil {
			t.Error(closeErr)
		}
	})
	fixture.owner, err = adclient.New(adclient.Options{
		Locator: fixture.locator, Authentication: fixture.broker, Principal: "alice@EXAMPLE.TEST", Realm: "EXAMPLE.TEST",
		Trust: trust, Protection: protection, BaseDN: base, Hooks: hooks,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			for _, peer := range fixture.peers {
				if address == peer.address {
					connection, dialErr := peer.dial(ctx, network, address)
					if dialErr == nil && fixture.wrap != nil {
						connection = fixture.wrap(address, connection)
					}
					return connection, dialErr
				}
			}
			return nil, fmt.Errorf("unexpected race address %q", address)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := fixture.owner.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return fixture
}

func (fixture *raceFixture) round() (<-chan int, []chan struct{}) {
	entered := make(chan int, len(fixture.peers))
	permits := make([]chan struct{}, len(fixture.peers))
	for i, peer := range fixture.peers {
		permits[i] = make(chan struct{})
		peer.mu.Lock()
		peer.beforeReply = func() {
			entered <- i
			select {
			case <-permits[i]:
			case <-peer.stop:
			}
		}
		peer.mu.Unlock()
	}
	return entered, permits
}

func awaitRace(t *testing.T, entered <-chan int, count int) {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for range count {
		select {
		case <-entered:
		case <-timer.C:
			t.Fatal("competing reads did not start immediately")
		}
	}
}

func TestRaceImmediateCancellationAndPooledWinnerReuse(t *testing.T) {
	t.Parallel()
	for _, protection := range []string{"tls", "gss_seal"} {
		for _, mode := range []adclient.RaceMode{adclient.RaceSingleUse, adclient.RacePooled} {
			t.Run(fmt.Sprintf("%s/%d", protection, mode), func(t *testing.T) {
				fixture := newRaceFixture(t, protection, "")
				racer, err := fixture.owner.WithRacing(adclient.RaceOptions{Mode: mode, MaxCandidates: 2})
				if err != nil {
					t.Fatal(err)
				}
				if fixture.broker.acquired.Load() != 0 || fixture.peers[0].dials.Load()+fixture.peers[1].dials.Load() != 0 {
					t.Fatal("constructing racing view performed work")
				}
				for round := range 2 {
					entered, permits := fixture.round()
					done := make(chan error, 1)
					go func() {
						entries, provenance, err := racer.SearchWithProvenance(t.Context(), brokerSearch(), adclient.SearchOptions{})
						if err == nil && (len(entries) != 1 || provenance.Endpoint.Hostname != "dc1.example.test" || provenance.ConnectionID == 0) {
							err = fmt.Errorf("wrong elected response/provenance: %v %v", entries, provenance)
						}
						done <- err
					}()
					awaitRace(t, entered, 2)
					close(permits[0])
					select {
					case err := <-done:
						if err != nil {
							t.Fatal(err)
						}
					case <-time.After(5 * time.Second):
						t.Fatal("winner waited for blocked losing response")
					}
					close(permits[1])
					want := int32(round + 1)
					if mode == adclient.RacePooled {
						want = 1
					}
					if fixture.peers[0].dials.Load() != want {
						t.Fatal("winner connection reuse mismatch", fixture.peers[0].dials.Load(), want)
					}
					if fixture.broker.acquired.Load() != int32(round+1) || fixture.broker.released.Load() != int32(round+1) {
						t.Fatal("operation lease duplicated or released before drain")
					}
				}
				if err := racer.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
				if fixture.broker.contexts.Load() != fixture.broker.deleted.Load() {
					t.Fatal("losing/winning security contexts leaked", fixture.broker.contexts.Load(), fixture.broker.deleted.Load())
				}
				if fixture.locator.Inventory().Closed || fixture.broker.validity.Err() != nil {
					t.Fatal("racing close destroyed borrowed owners")
				}
				if _, err := racer.Search(t.Context(), brokerSearch()); !errors.Is(err, adclient.ErrClosed) {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestRaceBusyPoolDoesNotQueueAndCancellationAllowsColdRetry(t *testing.T) {
	t.Parallel()
	fixture := newRaceFixture(t, "gss_seal", "")
	racer, err := fixture.owner.WithRacing(adclient.RaceOptions{Mode: adclient.RacePooled, MaxCandidates: 2})
	if err != nil {
		t.Fatal(err)
	}
	entered, permits := fixture.round()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := racer.Search(ctx, brokerSearch()); done <- err }()
	awaitRace(t, entered, 2)
	if _, err := racer.Search(t.Context(), brokerSearch()); !errors.Is(err, adclient.ErrRaceCapacity) {
		t.Fatal("busy lanes queued or were duplicated", err)
	}
	if fixture.peers[0].dials.Load()+fixture.peers[1].dials.Load() != 2 {
		t.Fatal("busy operation made another connection")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, permit := range permits {
		close(permit)
	}
	for _, peer := range fixture.peers {
		peer.mu.Lock()
		peer.beforeReply = nil
		peer.mu.Unlock()
	}
	if _, err := racer.Search(t.Context(), brokerSearch()); err != nil {
		t.Fatal("cancellation poisoned pool capacity/health", err)
	}
}

func TestRaceFirstCompleteAbsenceWinsAndSearchPolicyIsPreserved(t *testing.T) {
	t.Parallel()
	fixture := newRaceFixture(t, "gss_seal", "DC=example,DC=test")
	fixture.peers[0].searchReply = func(id int64, _ *ber.Packet) []byte {
		done, err := ber.ReadPacket(bytes.NewReader(brokerMessage(id, 5, 0, "")))
		if err != nil {
			t.Error(err)
			return nil
		}
		controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
		controls.AppendChild(ldap.NewControlPaging(0).Encode())
		done.AppendChild(controls)
		return done.Bytes()
	}
	racer, err := fixture.owner.WithRacing(adclient.RaceOptions{MaxCandidates: 2})
	if err != nil {
		t.Fatal(err)
	}
	entered, permits := fixture.round()
	selector, err := directory.UserBySAM("alice")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		entry, err := racer.WithSearchOptions(adclient.SearchOptions{SingleNamingContext: true}).FindUnique(t.Context(), selector, []string{"mail"})
		if entry != nil {
			err = fmt.Errorf("absent replica result was replaced: %v", entry)
		}
		done <- err
	}()
	awaitRace(t, entered, 2)
	close(permits[0])
	if err := <-done; !errors.Is(err, directory.ErrNotFound) {
		t.Fatal("race hunted for favorable replica", err)
	}
	close(permits[1])
	if _, err := racer.SearchWithOptions(t.Context(), brokerSearch(), adclient.SearchOptions{SingleNamingContext: true}); !errors.Is(err, adclient.ErrSearchPolicy) {
		t.Fatal("racing bypassed single naming context policy", err)
	}
}

func TestRaceGenerationRetirementAndBrokerReleaseInvalidation(t *testing.T) {
	t.Parallel()
	fixture := newRaceFixture(t, "gss_seal", "")
	fixture.resolver.targets = []string{"dc1.example.test"}
	racer, err := fixture.owner.WithRacing(adclient.RaceOptions{Mode: adclient.RacePooled, MaxCandidates: 1})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := racer.Search(t.Context(), brokerSearch()); err != nil {
			t.Fatal(err)
		}
	}
	fixture.resolver.mu.Lock()
	fixture.resolver.targets = []string{"dc2.example.test"}
	fixture.resolver.mu.Unlock()
	if _, err := racer.Search(t.Context(), brokerSearch()); err != nil {
		t.Fatal(err)
	}
	if fixture.peers[0].dials.Load() != 1 || fixture.peers[1].dials.Load() != 1 || fixture.broker.deleted.Load() != 1 {
		t.Fatal("topology change leaked or reused retired endpoint")
	}
	fixture.broker.mu.Lock()
	fixture.broker.releaseHook = func() { fixture.broker.rotate(true) }
	fixture.broker.mu.Unlock()
	if entries, err := racer.Search(t.Context(), brokerSearch()); len(entries) != 0 || !errors.Is(err, adclient.ErrAuthenticationInvalidated) {
		t.Fatal("release invalidation published a result", entries, err)
	}
	if fixture.broker.contexts.Load() != fixture.broker.deleted.Load() {
		t.Fatal("release invalidation retained authenticated pool context")
	}
}

func TestRaceOptionsAndConcurrentClose(t *testing.T) {
	t.Parallel()
	fixture := newRaceFixture(t, "gss_seal", "")
	for _, options := range []adclient.RaceOptions{{Mode: 2}, {MaxCandidates: -1}, {MaxCandidates: 9}, {MaxConcurrentOperations: 33}} {
		if racer, err := fixture.owner.WithRacing(options); racer != nil || !errors.Is(err, adclient.ErrInvalidRaceOptions) {
			t.Fatal(racer, err)
		}
		pin, err := fixture.owner.Pin(adclient.PinOptions{Endpoint: adclient.Endpoint{
			Hostname: "dc1.example.test", Port: 1389, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.11")},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if view, err := pin.WithRacing(adclient.RaceOptions{}); view != nil || !errors.Is(err, adclient.ErrPinnedOperation) {
			t.Fatal("pinned sequence silently raced", view, err)
		}
		if err := pin.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	racer, err := fixture.owner.WithRacing(adclient.RaceOptions{Mode: adclient.RacePooled, MaxCandidates: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := racer.Search(t.Context(), brokerSearch()); err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			if err := racer.Close(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	workers.Wait()
	if fixture.broker.deleted.Load() != fixture.broker.contexts.Load() {
		t.Fatal("concurrent close leaked contexts")
	}
}

func TestRaceBackoffSkipsFailedRouteWithoutConsumingCandidateBudget(t *testing.T) {
	t.Parallel()
	fixture := newRaceFixture(t, "gss_seal", "")
	fixture.resolver.targets = []string{"dc1.example.test"}
	fixture.peers[0].searchReply = func(id int64, _ *ber.Packet) []byte {
		return brokerMessage(id, 5, ldap.LDAPResultUnavailable, "")
	}
	racer, err := fixture.owner.WithRacing(adclient.RaceOptions{Mode: adclient.RacePooled, MaxCandidates: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := racer.Search(t.Context(), brokerSearch()); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) {
		t.Fatal(err)
	}
	fixture.resolver.mu.Lock()
	fixture.resolver.targets = []string{"dc1.example.test", "dc2.example.test"}
	fixture.resolver.mu.Unlock()
	if _, err := racer.Search(t.Context(), brokerSearch()); err != nil {
		t.Fatal("backoff consumed all race slots", err)
	}
	if fixture.peers[0].dials.Load() != 1 || fixture.peers[1].dials.Load() != 1 {
		t.Fatal("failed route retried instead of eligible failover")
	}
}

func TestRaceCompletedLDAPNegativeWins(t *testing.T) {
	t.Parallel()
	fixture := newRaceFixture(t, "gss_seal", "")
	fixture.peers[0].searchReply = func(id int64, _ *ber.Packet) []byte {
		return brokerMessage(id, 5, ldap.LDAPResultNoSuchObject, "")
	}
	racer, err := fixture.owner.WithRacing(adclient.RaceOptions{MaxCandidates: 2})
	if err != nil {
		t.Fatal(err)
	}
	entered, permits := fixture.round()
	done := make(chan error, 1)
	go func() { _, err := racer.Search(t.Context(), brokerSearch()); done <- err }()
	awaitRace(t, entered, 2)
	close(permits[0])
	if err := <-done; !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		t.Fatal("LDAP negative was replaced by a favorable replica", err)
	}
	close(permits[1])
}

func TestRaceOperationCapacityAndCanceledCloseRetry(t *testing.T) {
	t.Parallel()
	fixture := newRaceFixture(t, "gss_seal", "")
	racer, err := fixture.owner.WithRacing(adclient.RaceOptions{Mode: adclient.RacePooled, MaxCandidates: 2, MaxConcurrentOperations: 1})
	if err != nil {
		t.Fatal(err)
	}
	entered, permits := fixture.round()
	done := make(chan error, 1)
	go func() { _, err := racer.Search(t.Context(), brokerSearch()); done <- err }()
	awaitRace(t, entered, 2)
	if _, err := racer.Search(t.Context(), brokerSearch()); !errors.Is(err, adclient.ErrRaceCapacity) || fixture.broker.acquired.Load() != 1 {
		t.Fatal("operation bound bypassed", err, fixture.broker.acquired.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := racer.Close(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("expired cleanup reported successful drain", err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, permit := range permits {
		close(permit)
	}
	if err := racer.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if fixture.broker.contexts.Load() != fixture.broker.deleted.Load() || fixture.broker.acquired.Load() != fixture.broker.released.Load() {
		t.Fatal("canceled cleanup leaked owned work")
	}
}

func TestRaceDoesNotElectOrMergePartialPages(t *testing.T) {
	t.Parallel()
	fixture := newRaceFixture(t, "gss_seal", "")
	entered := make(chan int, 3)
	first, second, other := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var pages atomic.Int32
	fixture.peers[0].beforeReply = func() {
		entered <- 0
		permit := first
		if pages.Add(1) > 1 {
			permit = second
		}
		select {
		case <-permit:
		case <-fixture.peers[0].stop:
		}
	}
	fixture.peers[1].beforeReply = func() {
		entered <- 1
		select {
		case <-other:
		case <-fixture.peers[1].stop:
		}
	}
	fixture.peers[0].searchReply = func(id int64, _ *ber.Packet) []byte {
		done, err := ber.ReadPacket(bytes.NewReader(brokerMessage(id, 5, 0, "")))
		if err != nil {
			t.Error(err)
			return nil
		}
		controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
		paging := ldap.NewControlPaging(0)
		paging.SetCookie([]byte("next"))
		controls.AppendChild(paging.Encode())
		done.AppendChild(controls)
		return append(brokerEntry(id, "CN=partial,DC=example,DC=test"), done.Bytes()...)
	}
	fixture.peers[1].entryReply = func(id int64, _ *ber.Packet) []byte {
		return brokerEntry(id, "CN=complete,DC=example,DC=test")
	}
	racer, err := fixture.owner.WithRacing(adclient.RaceOptions{MaxCandidates: 2})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		request := ldap.NewSearchRequest("DC=example,DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
			"(objectClass=*)", []string{"mail"}, nil)
		rows, err := racer.Search(t.Context(), request)
		if err == nil && (len(rows) != 1 || rows[0].DN != "CN=complete,DC=example,DC=test") {
			err = fmt.Errorf("partial pages elected/merged: %v", rows)
		}
		done <- err
	}()
	awaitRace(t, entered, 2)
	close(first)
	awaitRace(t, entered, 1)
	select {
	case err := <-done:
		t.Fatal("partial page elected before complete response", err)
	default:
	}
	close(other)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	close(second)
}
