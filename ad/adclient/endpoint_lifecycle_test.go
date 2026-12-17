package adclient_test

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/ldap/v3"
)

func TestPinnedIdleConnectionLossCannotSilentlyReconnect(t *testing.T) {
	_, a, bpeer, parent := pinnedPeers(t, "tls")
	client := pinClient(t, parent, pinA())
	if _, err := client.Search(t.Context(), pinnedRead("", "highestCommittedUSN")); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	for connection := range a.connections {
		_ = connection.Close()
	}
	a.mu.Unlock()
	if rows, err := client.Search(t.Context(), pinnedRead("", "highestCommittedUSN")); rows != nil ||
		!errors.Is(err, adclient.ErrPinnedFailed) || a.dials.Load() != 1 || bpeer.dials.Load() != 0 {
		t.Fatal("lost idle connection was silently replaced", rows, err)
	}
}

func TestPinnedAddressElectionIsFixedAcrossReadsAndGenerationChanges(t *testing.T) {
	b, a, _, parent := pinnedPeers(t, "tls")
	original, _ := parent.PinnedEndpoint()
	if original.Hostname != "" {
		t.Fatal("ordinary parent already pinned")
	}
	var failed atomic.Int32
	options := pinA()
	options.Endpoint.Addresses = append([]netip.Addr{netip.MustParseAddr("192.0.2.99")}, options.Endpoint.Addresses...)
	client, err := adclient.New(adclient.Options{
		Endpoint: &options.Endpoint, Authentication: b, Realm: "EXAMPLE.TEST",
		Trust: a.trust, Protection: "tls", DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address == "192.0.2.99:16389" {
				failed.Add(1)
				return nil, errors.New("synthetic unreachable address")
			}
			return a.dial(ctx, network, address)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := client.Close(t.Context()); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	var receipt adclient.EndpointProvenance
	for range 3 {
		_, receipt, err = client.SearchWithProvenance(t.Context(), pinnedRead("", "highestCommittedUSN"), adclient.SearchOptions{})
		if err != nil || receipt.ConnectionID != 1 || receipt.DialAddress != a.address || a.dials.Load() != 1 {
			t.Fatal("address election replaced the warm session", receipt, err)
		}
	}
	receipt.Endpoint.Addresses[0] = netip.MustParseAddr("192.0.2.98")
	before := failed.Load()
	b.rotate(false)
	_, receipt, err = client.SearchWithProvenance(t.Context(), pinnedRead("", "highestCommittedUSN"), adclient.SearchOptions{})
	if err != nil || receipt.ConnectionID != 2 || a.dials.Load() != 2 || failed.Load() != before ||
		len(receipt.Endpoint.Addresses) != 1 || receipt.Endpoint.Addresses[0].String() != "192.0.2.11" {
		t.Fatal("rotation retried unselected hints or shared a returned receipt", receipt, err)
	}
}

func TestPinnedTLSMismatchFailsBeforeContextFactoryAndIsTerminal(t *testing.T) {
	t.Parallel()
	b, a, _, parent := pinnedPeers(t, "tls")
	a.tcp = true
	options := pinA()
	options.Endpoint.Hostname = "dc-b.example.test"
	client := pinClient(t, parent, options)
	rows, receipt, err := client.SearchWithProvenance(t.Context(), brokerSearch(), adclient.SearchOptions{})
	var mismatch x509.HostnameError
	if !errors.As(err, &mismatch) || !errors.Is(err, adclient.ErrPinnedFailed) || rows != nil ||
		b.contexts.Load() != 0 || a.searches.Load() != 0 || receipt.Endpoint.Hostname != "dc-b.example.test" ||
		receipt.DialAddress != a.address {
		t.Fatal("numeric route replaced logical TLS identity", rows, receipt, err)
	}
	if _, err := client.Search(t.Context(), brokerSearch()); !errors.Is(err, adclient.ErrPinnedFailed) || a.dials.Load() != 1 {
		t.Fatal("failed TLS sequence retried", err)
	}
}

func TestPinnedLocalAndDirectoryErrorsDoNotFailHealthySequence(t *testing.T) {
	_, a, _, parent := pinnedPeers(t, "tls")
	client := pinClient(t, parent, pinA())
	if _, err := client.Search(t.Context(), nil); err == nil {
		t.Fatal("nil request accepted")
	}
	selector, err := directory.UserBySAM("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.FindUnique(t.Context(), directory.Selector{}, []string{"mail"}); err == nil || errors.Is(err, adclient.ErrPinnedFailed) {
		t.Fatal("local unique-read failure broke sequence", err)
	}
	if _, _, err := client.FindUniqueWithProvenance(t.Context(), selector, []string{"mail"}); err != nil {
		t.Fatal("healthy sequence was poisoned by local validation", err)
	}
	a.mu.Lock()
	reply := a.entryReply
	a.entryReply = func(id int64, query *ber.Packet) []byte {
		if query.Children[1].Value == int64(ldap.ScopeWholeSubtree) {
			return nil
		}
		return reply(id, query)
	}
	a.mu.Unlock()
	if entry, receipt, err := client.FindUniqueWithProvenance(t.Context(), selector, []string{"mail"}); entry != nil ||
		!errors.Is(err, directory.ErrNotFound) || errors.Is(err, adclient.ErrPinnedFailed) || receipt.ConnectionID != 1 {
		t.Fatal("complete empty answer was treated as a broken endpoint", entry, receipt, err)
	}
	if _, err := client.Search(t.Context(), brokerSearch()); err != nil || a.dials.Load() != 1 {
		t.Fatal("directory absence poisoned healthy sequence", err)
	}
}

func TestPinnedSearchViewPreservesPolicyAndProvenance(t *testing.T) {
	_, _, _, parent := pinnedPeers(t, "tls")
	client := pinClient(t, parent, pinA())
	view := client.WithSearchOptions(adclient.SearchOptions{SingleNamingContext: true})
	if rows, receipt, err := view.SearchWithProvenance(t.Context(), pinnedRead("", "highestCommittedUSN")); rows != nil ||
		!errors.Is(err, adclient.ErrSearchPolicy) || receipt.Source != adclient.EndpointExplicit || receipt.ConnectionID != 0 {
		t.Fatal("provenance forwarding lost view's strict scope policy", rows, receipt, err)
	}
	selector, err := directory.UserBySAM("alice")
	if err != nil {
		t.Fatal(err)
	}
	entry, receipt, err := view.FindUniqueWithProvenance(t.Context(), selector, []string{"mail"})
	if err != nil || entry == nil || receipt.Endpoint.Hostname != "dc-a.example.test" || receipt.ConnectionID != 1 {
		t.Fatal("typed scoped provenance forwarding failed", entry, receipt, err)
	}
}

func TestPinnedConcurrentReadsKeepTheirOwnReceipts(t *testing.T) {
	b, a, _, parent := pinnedPeers(t, "tls")
	client := pinClient(t, parent, pinA())
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			rows, receipt, err := client.SearchWithProvenance(t.Context(), pinnedRead("", "highestCommittedUSN"), adclient.SearchOptions{})
			if err != nil || len(rows) != 1 || receipt.DialAddress != a.address || receipt.ConnectionID != 1 ||
				receipt.Endpoint.Hostname != "dc-a.example.test" {
				t.Error("concurrent read/receipt mismatch", rows, receipt, err)
				return
			}
			receipt.Endpoint.Addresses[0] = netip.MustParseAddr("192.0.2.99")
		})
	}
	workers.Wait()
	if b.acquired.Load() != 8 || b.released.Load() != 8 || a.dials.Load() != 1 {
		t.Fatal("concurrent pin did not serialize owned wire work and authorize each read")
	}
}

func TestPinnedActiveCancellationTerminatesOnlyItsSequence(t *testing.T) {
	b, a, _, parent := pinnedPeers(t, "tls")
	client, other := pinClient(t, parent, pinA()), pinClient(t, parent, pinB())
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	a.beforeReply = func() { close(entered); <-release }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		rows, err := client.Search(ctx, brokerSearch())
		if rows != nil {
			done <- errors.New("canceled pin published rows")
			return
		}
		done <- err
	}()
	<-entered
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) || !errors.Is(err, adclient.ErrPinnedFailed) {
		t.Fatal("active pinned cancellation lost its classification", err)
	}
	if err := client.Close(t.Context()); err != nil || b.validity.Err() != nil {
		t.Fatal("canceled lane cleanup damaged broker", err)
	}
	if _, err := other.Search(t.Context(), brokerSearch()); err != nil {
		t.Fatal("canceled pin interrupted sibling", err)
	}
}

func TestPinnedLateResolveHookRevocationDoesNotRetainAnswers(t *testing.T) {
	b, a, _, _ := pinnedPeers(t, "tls")
	resolver := &pinnedResolver{lookup: func(ctx context.Context, _ string) ([]string, error) {
		return []string{"192.0.2.11"}, ctx.Err()
	}}
	var revoke sync.Once
	client, err := adclient.New(adclient.Options{
		Endpoint: &adclient.Endpoint{Hostname: "dc-a.example.test", Port: 16389},
		Resolver: resolver, Authentication: b, Realm: "EXAMPLE.TEST", Trust: a.trust, Protection: "tls", DialContext: a.dial,
		Hooks: observe.Hooks{Trace: func(_ context.Context, event observe.TraceEvent) {
			if event.Operation == "ad_pinned_resolve" && event.Phase == observe.TraceCompleted {
				revoke.Do(func() { b.cancel(errBrokerLocked) })
			}
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := client.Close(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	if _, err := client.Search(t.Context(), brokerSearch()); !errors.Is(err, adclient.ErrAuthenticationInvalidated) || a.dials.Load() != 0 {
		t.Fatal("late resolution revocation admitted LDAP work", err)
	}
	b.rotate(false)
	if _, err := client.Search(t.Context(), brokerSearch()); err != nil || resolver.calls.Load() != 2 {
		t.Fatal("revoked lookup answers persisted into a fresh generation", err)
	}
}

func TestFrozenPinnedAPI(t *testing.T) {
	for _, contract := range []struct {
		value any
		names []string
	}{
		{adclient.Endpoint{}, []string{"Hostname", "Port", "Addresses"}},
		{adclient.PinOptions{}, []string{"Endpoint", "Resolver", "ReadProfile"}},
		{adclient.EndpointProvenance{}, []string{"Source", "Endpoint", "DialAddress", "Peer", "ConnectionID"}},
	} {
		actual := reflect.TypeOf(contract.value)
		if actual.NumField() != len(contract.names) {
			t.Fatal("pinned field inventory changed", actual)
		}
		for index, name := range contract.names {
			if actual.Field(index).Name != name {
				t.Fatal("pinned field order changed", actual, name)
			}
		}
	}
	if reflect.TypeFor[adclient.HostResolver]().NumMethod() != 1 {
		t.Fatal("HostResolver method inventory changed")
	}
	var _ interface {
		SearchWithProvenance(context.Context, *ldap.SearchRequest, adclient.SearchOptions) ([]adclient.Entry, adclient.EndpointProvenance, error)
		FindUniqueWithProvenance(context.Context, directory.Selector, []string) (*adclient.Entry, adclient.EndpointProvenance, error)
	} = (*adclient.Client)(nil)
}
