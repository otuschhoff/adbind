package adclient_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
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

type pinnedResolver struct {
	calls  atomic.Int32
	lookup func(context.Context, string) ([]string, error)
}

func (resolver *pinnedResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	resolver.calls.Add(1)
	return resolver.lookup(ctx, host)
}

func pinnedRead(base string, attributes ...string) *ldap.SearchRequest {
	return ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2, 0, false,
		"(objectClass=*)", attributes, nil)
}

func pinnedEntry(id int64, base string, attributes map[string][][]byte) []byte {
	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "")
	entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, base, ""))
	body := ber.NewSequence("")
	names := make([]string, 0, len(attributes))
	for name := range attributes {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		attribute := ber.NewSequence("")
		attribute.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
		values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		for _, value := range attributes[name] {
			values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(value), ""))
		}
		attribute.AppendChild(values)
		body.AppendChild(attribute)
	}
	entry.AppendChild(body)
	return brokerEnvelope(id, entry).Bytes()
}

func pinnedPeers(t *testing.T, protection string) (*broker, *brokerPeer, *brokerPeer, *adclient.Client) {
	t.Helper()
	b := newBroker(t)
	b.services = map[string]bool{"ldap/dc-a.example.test@EXAMPLE.TEST": true, "ldap/dc-b.example.test@EXAMPLE.TEST": true}
	a := newNamedBrokerPeer(t, protection, "dc-a.example.test", "192.0.2.11:16389")
	bpeer := newNamedBrokerPeer(t, protection, "dc-b.example.test", "[2001:db8::12]:26389")
	certificates := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.certificate}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bpeer.certificate})...)
	trust, err := adclient.NewTrustFromPEM(adclient.TrustPolicy{}, certificates)
	if err != nil {
		t.Fatal(err)
	}
	for label, peer := range map[string]*brokerPeer{"a": a, "b": bpeer} {
		peer.entryReply = func(id int64, query *ber.Packet) []byte {
			base := query.Children[0].Data.String()
			attributes := map[string][][]byte{}
			for _, selector := range query.Children[7].Children {
				name := selector.Data.String()
				switch name {
				case "defaultNamingContext":
					attributes[name] = [][]byte{[]byte("DC=" + label + ",DC=example,DC=test")}
				case "dnsHostName":
					attributes[name] = [][]byte{[]byte("dc-" + label + ".example.test")}
				case "highestCommittedUSN":
					attributes[name] = [][]byte{[]byte(map[string]string{"a": "101", "b": "202"}[label])}
				case "dsServiceName":
					attributes[name] = [][]byte{[]byte("CN=NTDS Settings,CN=" + label + ",CN=Configuration,DC=example,DC=test")}
				case "invocationId":
					attributes[name] = [][]byte{append([]byte{0, 0xff}, bytes.Repeat([]byte(label), 14)...)}
				case "member;range=0-1":
					attributes[name] = [][]byte{[]byte("CN=one,DC=" + label), []byte("CN=two,DC=" + label)}
				case "member;range=2-*":
					attributes[name] = [][]byte{[]byte("CN=three,DC=" + label)}
				default:
					attributes[name] = [][]byte{[]byte(label + ":" + name)}
				}
			}
			return pinnedEntry(id, base, attributes)
		}
	}
	parent, _ := brokerClient(t, b, a, func(options *adclient.Options) {
		options.Trust = trust
		options.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			switch address {
			case a.address:
				return a.dial(ctx, network, address)
			case bpeer.address:
				return bpeer.dial(ctx, network, address)
			default:
				return nil, fmt.Errorf("unconfigured test target %s", address)
			}
		}
	})
	return b, a, bpeer, parent
}

func pinClient(t *testing.T, parent *adclient.Client, options adclient.PinOptions) *adclient.Client {
	t.Helper()
	client, err := parent.Pin(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := client.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	return client
}

func pinA() adclient.PinOptions {
	return adclient.PinOptions{Endpoint: adclient.Endpoint{
		Hostname: "DC-A.EXAMPLE.TEST.", Port: 16389,
		Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.11")},
	}}
}

func pinB() adclient.PinOptions {
	return adclient.PinOptions{Endpoint: adclient.Endpoint{
		Hostname: "dc-b.example.test", Port: 26389,
		Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::12")},
	}}
}

func TestPinnedPublicSequenceIdentityMetadataAndRanges(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			b, a, bpeer, parent := pinnedPeers(t, protection)
			pin := pinClient(t, parent, pinA())
			if b.acquired.Load()+a.dials.Load()+bpeer.dials.Load() != 0 || pin.DiscoveryInventory().LDAP.Discovered {
				t.Fatal("Pin performed I/O or manufactured discovery")
			}
			root, rootErr := directory.RootDSE(t.Context(), pin.WithSearchOptions(adclient.SearchOptions{}))
			if rootErr != nil {
				t.Fatal(rootErr)
			}
			if host, err := directory.SingleValue(root, "dnsHostName"); err != nil || host != "dc-a.example.test" {
				t.Fatal("RootDSE switched controller", host, err)
			}
			var receipt adclient.EndpointProvenance
			for _, request := range []*ldap.SearchRequest{
				pinnedRead("", "highestCommittedUSN", "dsServiceName"),
				pinnedRead("CN=NTDS Settings,CN=a,CN=Configuration,DC=example,DC=test", "invocationId"),
				pinnedRead("CN=Schema,CN=Configuration,DC=example,DC=test", "objectClass", "objectCategory"),
				pinnedRead("CN=group,DC=a,DC=example,DC=test", "member;range=0-1"),
				pinnedRead("CN=group,DC=a,DC=example,DC=test", "member;range=2-*"),
			} {
				rows, provenance, err := pin.SearchWithProvenance(t.Context(), request, adclient.SearchOptions{})
				if err != nil || len(rows) != 1 || provenance.Source != adclient.EndpointExplicit ||
					provenance.Endpoint.Address() != "dc-a.example.test:16389" || provenance.DialAddress != a.address ||
					provenance.Peer != "pipe" || provenance.ConnectionID != 1 {
					t.Fatal("pinned result/provenance mismatch", rows, provenance, err)
				}
				if request.Attributes[0] == "invocationId" && !bytes.Equal(rows[0].Attributes[0].Values[0],
					append([]byte{0, 0xff}, bytes.Repeat([]byte("a"), 14)...)) {
					t.Fatal("invocation-ID binary value changed")
				}
				for _, attribute := range rows[0].Attributes {
					if strings.HasPrefix(attribute.Name, "member;range=") && attribute.Name != request.Attributes[0] {
						t.Fatal("ranged attribute option was lost")
					}
				}
				receipt = provenance
			}
			selector, err := directory.UserBySAM("alice")
			if err != nil {
				t.Fatal(err)
			}
			entry, provenance, err := pin.FindUniqueWithProvenance(t.Context(), selector, []string{"objectCategory"})
			if err != nil || entry == nil || provenance.ConnectionID != receipt.ConnectionID ||
				!strings.Contains(entry.DN, "DC=a,") || b.acquired.Load() != 7 || b.released.Load() != 7 ||
				a.dials.Load() != 1 || bpeer.dials.Load() != 0 || parent.DiscoveryInventory().LDAP.Discovered {
				t.Fatal("typed read changed target or bypassed admission", entry, provenance, err)
			}
			other := pinClient(t, parent, pinB())
			rows, provenance, err := other.SearchWithProvenance(t.Context(), pinnedRead("", "highestCommittedUSN"), adclient.SearchOptions{})
			if err != nil || string(rows[0].Attributes[0].Values[0]) != "202" ||
				provenance.DialAddress != bpeer.address || provenance.Endpoint.Port != 26389 {
				t.Fatal("second controller's data/port/IPv6 provenance lost", rows, provenance, err)
			}
			if _, err := parent.Refresh(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := pin.Search(t.Context(), pinnedRead("", "highestCommittedUSN")); err != nil ||
				a.dials.Load() != 1 || bpeer.dials.Load() != 1 {
				t.Fatal("parent discovery refresh rerouted the pinned sequence", err)
			}
			if err := parent.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := pin.Search(t.Context(), pinnedRead("", "highestCommittedUSN")); err != nil {
				t.Fatal("borrowed parent Close destroyed pinned session", err)
			}
			if err := pin.Close(t.Context()); err != nil || b.validity.Err() != nil {
				t.Fatal("pin cleanup destroyed shared authorization", err)
			}
			if _, err := other.Search(t.Context(), pinnedRead("", "highestCommittedUSN")); err != nil {
				t.Fatal("sibling pin closed with unrelated lane", err)
			}
		})
	}
}

func TestPinnedFailureIsTerminalAndNeverReplayed(t *testing.T) {
	b, a, bpeer, parent := pinnedPeers(t, "tls")
	pin := pinClient(t, parent, pinA())
	if _, err := pin.Search(t.Context(), pinnedRead("", "highestCommittedUSN")); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.beforeReply = func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		for connection := range a.connections {
			_ = connection.Close()
		}
	}
	a.mu.Unlock()
	if rows, receipt, err := pin.SearchWithProvenance(t.Context(), pinnedRead("", "highestCommittedUSN"), adclient.SearchOptions{}); rows != nil ||
		!errors.Is(err, adclient.ErrPinnedFailed) || receipt.DialAddress != a.address {
		t.Fatal("interrupted collection returned valid data", rows, receipt, err)
	}
	authorized, searches := b.acquired.Load(), a.searches.Load()
	for range 2 {
		if rows, err := pin.Search(t.Context(), pinnedRead("", "highestCommittedUSN")); rows != nil || !errors.Is(err, adclient.ErrPinnedFailed) {
			t.Fatal("terminal pin admitted another read", rows, err)
		}
	}
	if b.acquired.Load() != authorized || a.dials.Load() != 1 || a.searches.Load() != searches ||
		bpeer.dials.Load() != 0 || parent.DiscoveryInventory().LDAP.Discovered {
		t.Fatal("failed pin replayed, discovered or switched controllers")
	}
	other := pinClient(t, parent, pinB())
	if _, err := other.Search(t.Context(), pinnedRead("", "highestCommittedUSN")); err != nil {
		t.Fatal("explicit restart on another controller failed", err)
	}
}

func TestPinnedTargetAdmissionAndResolverSnapshots(t *testing.T) {
	b, a, _, parent := pinnedPeers(t, "tls")
	resolver := &pinnedResolver{lookup: func(ctx context.Context, name string) ([]string, error) {
		if name != "dc-a.example.test" {
			t.Fatal("resolved unrelated name", name)
		}
		return []string{"192.0.2.11"}, ctx.Err()
	}}
	pin, err := adclient.New(adclient.Options{
		Endpoint: &adclient.Endpoint{Hostname: "dc-a.example.test", Port: 16389},
		Resolver: resolver, Authentication: brokerAcquireFunc(func(ctx context.Context) (adclient.AuthenticationLease, error) {
			target, ok := adclient.TargetFromContext(ctx)
			if !ok || target.Address() != "dc-a.example.test:16389" {
				t.Fatal("broker did not receive pre-network logical target", target)
			}
			if b.acquired.Load() == 0 && resolver.calls.Load()+a.dials.Load() != 0 {
				t.Fatal("resolution/network work preceded first admission")
			}
			return b.Acquire(ctx)
		}), Realm: "EXAMPLE.TEST", Trust: a.trust, Protection: "tls", DialContext: a.dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := pin.Close(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	if target, ok := pin.PinnedEndpoint(); !ok || target.Hostname != "dc-a.example.test" || resolver.calls.Load() != 0 {
		t.Fatal("configuration snapshot performed resolution", target)
	}
	for range 2 {
		if _, err := pin.Search(t.Context(), pinnedRead("", "highestCommittedUSN")); err != nil {
			t.Fatal(err)
		}
	}
	if resolver.calls.Load() != 1 || a.dials.Load() != 1 {
		t.Fatal("sequence did not freeze its controlled resolution")
	}
	b.rotate(false)
	if _, receipt, err := pin.SearchWithProvenance(t.Context(), pinnedRead("", "highestCommittedUSN"), adclient.SearchOptions{}); err != nil ||
		receipt.ConnectionID != 2 || resolver.calls.Load() != 1 || a.dials.Load() != 2 {
		t.Fatal("authorized generation replacement changed pinned target or hid new socket", receipt, err)
	}
	b.mu.Lock()
	b.locked = true
	b.mu.Unlock()
	if rows, err := pin.Search(t.Context(), pinnedRead("", "highestCommittedUSN")); rows != nil || !errors.Is(err, errBrokerLocked) ||
		a.dials.Load() != 2 {
		t.Fatal("warm pin bypassed broker denial", rows, err)
	}
	if _, err := parent.Refresh(t.Context()); !errors.Is(err, errBrokerLocked) {
		t.Fatal("pin changed shared broker policy", err)
	}
}

func TestPinnedValidationCopiesAndNoIO(t *testing.T) {
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	parent, _ := brokerClient(t, b, peer, nil)
	for _, invalid := range []adclient.PinOptions{
		{},
		{Endpoint: adclient.Endpoint{Hostname: "dc.example.test", Port: 1389}},
		{Endpoint: adclient.Endpoint{Hostname: "192.0.2.10", Port: 1389, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}},
		{Endpoint: adclient.Endpoint{Hostname: "evil/path", Port: 1389}},
		{Endpoint: adclient.Endpoint{Hostname: " dc.example.test", Port: 1389}},
		{Endpoint: adclient.Endpoint{Hostname: "dc.example.test", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}},
		{Endpoint: adclient.Endpoint{Hostname: "dc.example.test", Port: 1389, Addresses: []netip.Addr{{}}}},
		{Endpoint: adclient.Endpoint{Hostname: "dc.example.test", Port: 1389, Addresses: []netip.Addr{netip.IPv4Unspecified()}}},
		{Endpoint: adclient.Endpoint{Hostname: "dc.example.test", Port: 1389, Addresses: []netip.Addr{netip.MustParseAddr("224.0.0.1")}}},
		{Endpoint: adclient.Endpoint{Hostname: "dc.example.test", Port: 1389, Addresses: make([]netip.Addr, discovery.MaxAddresses+1)}},
		{Endpoint: pinA().Endpoint, Resolver: &pinnedResolver{}},
	} {
		if client, err := parent.Pin(invalid); client != nil || !errors.Is(err, adclient.ErrInvalidEndpoint) {
			t.Fatal("invalid explicit endpoint accepted", invalid, err)
		}
	}
	options := adclient.PinOptions{Endpoint: adclient.Endpoint{
		Hostname: "DC.EXAMPLE.TEST.", Port: 1389,
		Addresses: []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.10"), netip.MustParseAddr("192.0.2.10")},
	}}
	client := pinClient(t, parent, options)
	options.Endpoint.Addresses[0] = netip.MustParseAddr("192.0.2.99")
	target, ok := client.PinnedEndpoint()
	if !ok || target.Hostname != "dc.example.test" || len(target.Addresses) != 1 || target.Addresses[0].String() != "192.0.2.10" {
		t.Fatal("endpoint copy/normalization failed", target)
	}
	target.Addresses[0] = netip.MustParseAddr("192.0.2.99")
	if copied, _ := client.PinnedEndpoint(); copied.Addresses[0].String() != "192.0.2.10" {
		t.Fatal("configuration snapshot shares addresses")
	}
	if b.acquired.Load()+peer.dials.Load() != 0 {
		t.Fatal("constructors performed work")
	}
	before := parent.DiscoveryInventory()
	if result, err := client.Refresh(t.Context()); !errors.Is(err, adclient.ErrPinnedOperation) ||
		!reflect.ValueOf(result).IsZero() || !reflect.DeepEqual(parent.DiscoveryInventory(), before) {
		t.Fatal("pinned Refresh modified shared topology", result, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.Search(ctx, brokerSearch()); !errors.Is(err, context.Canceled) || b.acquired.Load() != 1 {
		t.Fatal("already canceled pin entered authentication", err)
	}
	if err := parent.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := parent.Pin(pinA()); !errors.Is(err, adclient.ErrClosed) {
		t.Fatal("closed parent constructed a new pin", err)
	}
}

func TestDefaultProtectionIsGSSSeal(t *testing.T) {
	t.Parallel()
	b, peer := newBroker(t), newBrokerPeer(t, "gss_seal")
	client, err := adclient.New(adclient.Options{
		Endpoint: &adclient.Endpoint{
			Hostname:  "dc.example.test",
			Port:      1389,
			Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
		},
		Authentication: b,
		Realm:          "EXAMPLE.TEST",
		DialContext:    peer.dial,
	})
	if err != nil {
		t.Fatalf("expected default gss_seal without Trust to succeed: %v", err)
	}
	defer func() {
		if closeErr := client.Close(t.Context()); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if _, err := client.Search(t.Context(), brokerSearch()); err != nil {
		t.Fatalf("expected Search over default gss_seal to succeed: %v", err)
	}
	if peer.dials.Load() != 1 {
		t.Fatalf("expected 1 gss_seal dial, got %d", peer.dials.Load())
	}
}

func TestPinnedResolverFailuresAreExplicitAndDoNotPoisonAdmission(t *testing.T) {
	b, a, _, parent := pinnedPeers(t, "tls")
	want := errors.New("synthetic resolution outage")
	resolver := &pinnedResolver{lookup: func(ctx context.Context, _ string) ([]string, error) {
		return []string{"192.0.2.11"}, errors.Join(want, ctx.Err())
	}}
	options := pinA()
	options.Endpoint.Addresses, options.Resolver = nil, resolver
	client := pinClient(t, parent, options)
	if rows, receipt, err := client.SearchWithProvenance(t.Context(), brokerSearch(), adclient.SearchOptions{}); rows != nil ||
		!errors.Is(err, want) || receipt.Endpoint.Hostname != "dc-a.example.test" || receipt.ConnectionID != 0 || a.dials.Load() != 0 {
		t.Fatal("partial/error resolver answer became LDAP data", rows, receipt, err)
	}
	for _, values := range [][]string{nil, {"bad-address"}, {"0.0.0.0"}, make([]string, discovery.MaxAddresses+1)} {
		resolver.lookup = func(context.Context, string) ([]string, error) { return values, nil }
		if rows, err := client.Search(t.Context(), brokerSearch()); rows != nil || !errors.Is(err, adclient.ErrInvalidEndpoint) {
			t.Fatal("malformed resolver answers were admitted", rows, err)
		}
	}
	resolver.lookup = func(ctx context.Context, _ string) ([]string, error) {
		return []string{"::ffff:192.0.2.11", "192.0.2.11"}, ctx.Err()
	}
	rows, receipt, err := client.SearchWithProvenance(t.Context(), brokerSearch(), adclient.SearchOptions{})
	if err != nil || len(rows) == 0 || !slices.Equal(receipt.Endpoint.Addresses, pinA().Endpoint.Addresses) ||
		receipt.DialAddress != a.address || b.acquired.Load() != b.released.Load() || a.dials.Load() != 1 {
		t.Fatal("resolution did not recover with a normalized target", receipt, err)
	}
}

func TestPinnedInvalidAddressesRejectedBeforeDial(t *testing.T) {
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	var dials atomic.Int32
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		return peer.dial(ctx, network, address)
	}
	parent, locator := brokerClient(t, b, peer, func(options *adclient.Options) {
		options.DialContext = dial
	})
	for _, address := range []string{
		"0.0.0.0", "::", "::%test0", "::ffff:0.0.0.0", "::ffff:0.0.0.0%test0",
		"224.0.0.1", "::ffff:224.0.0.1", "ff02::1%test0",
	} {
		t.Run(address, func(t *testing.T) {
			// A valid first address must not make a mixed answer admissible.
			pin := pinA()
			pin.Endpoint.Addresses = append(pin.Endpoint.Addresses, netip.MustParseAddr(address))
			options := adclient.Options{
				Endpoint: &pin.Endpoint, Authentication: b, Realm: "EXAMPLE.TEST",
				Trust: peer.trust, DialContext: dial,
			}
			acquired, dialed := b.acquired.Load(), dials.Load()
			if owner, err := adclient.New(options); owner != nil || !errors.Is(err, adclient.ErrInvalidEndpoint) {
				t.Errorf("New created client: %t, error: %v; want invalid endpoint", owner != nil, err)
				if owner != nil {
					if err := owner.Close(t.Context()); err != nil {
						t.Error(err)
					}
				}
			}
			if owner, err := parent.Pin(pin); owner != nil || !errors.Is(err, adclient.ErrInvalidEndpoint) {
				t.Errorf("Pin created client: %t, error: %v; want invalid endpoint", owner != nil, err)
				if owner != nil {
					if err := owner.Close(t.Context()); err != nil {
						t.Error(err)
					}
				}
			}
			if b.acquired.Load() != acquired || dials.Load() != dialed {
				t.Fatal("constructor performed admission or dialing")
			}
			resolver := &pinnedResolver{lookup: func(context.Context, string) ([]string, error) {
				return []string{"192.0.2.11", address}, nil
			}}
			pin.Endpoint.Addresses, pin.Resolver = nil, resolver
			owner := pinClient(t, parent, pin)
			rows, receipt, err := owner.SearchWithProvenance(t.Context(), brokerSearch(), adclient.SearchOptions{})
			if rows != nil || !errors.Is(err, adclient.ErrInvalidEndpoint) ||
				receipt.Source != adclient.EndpointExplicit || receipt.Endpoint.Hostname != "dc-a.example.test" ||
				receipt.ConnectionID != 0 || receipt.DialAddress != "" || receipt.Peer != "" {
				t.Errorf("invalid answer yielded rows %v, receipt %+v, error %v", rows, receipt, err)
			}
			if resolver.calls.Load() != 1 || b.acquired.Load() != acquired+1 ||
				b.released.Load() != acquired+1 || b.contexts.Load() != 0 || dials.Load() != dialed ||
				locator.Inventory().LDAP.Discovered {
				t.Fatal("invalid answer performed work beyond admission and resolution")
			}
		})
	}
}

func TestPinnedAddressNormalizationPreservesScope(t *testing.T) {
	_, _, _, parent := pinnedPeers(t, "tls")
	pin := pinA()
	linkLocal := netip.MustParseAddr("fe80::1%test0")
	otherScope := linkLocal.WithZone("test1")
	pin.Endpoint.Addresses = append(pin.Endpoint.Addresses, netip.MustParseAddr("::ffff:192.0.2.11"), linkLocal, otherScope, linkLocal)
	owner := pinClient(t, parent, pin)
	target, ok := owner.PinnedEndpoint()
	want := []netip.Addr{netip.MustParseAddr("192.0.2.11"), linkLocal, otherScope}
	if !ok || !slices.Equal(target.Addresses, want) {
		t.Fatalf("pinned addresses = %v, want %v", target.Addresses, want)
	}
}

func TestPinnedLateRevocationClearsDataButKeepsAttemptProvenance(t *testing.T) {
	b, a, _, parent := pinnedPeers(t, "tls")
	options := pinA()
	options.Endpoint.Hostname = "dc-a.example.test"
	owner, err := adclient.New(adclient.Options{
		Endpoint: &options.Endpoint, Authentication: b, Realm: "EXAMPLE.TEST",
		Trust: a.trust, DialContext: a.dial, Hooks: observe.Hooks{Trace: func(_ context.Context, event observe.TraceEvent) {
			if event.Operation == "ad_search" && event.Phase == observe.TraceCompleted {
				b.cancel(errBrokerLocked)
			}
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := owner.Close(t.Context()); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	rows, receipt, err := owner.SearchWithProvenance(t.Context(), brokerSearch(), adclient.SearchOptions{})
	if rows != nil || !errors.Is(err, adclient.ErrAuthenticationInvalidated) || receipt.DialAddress != a.address ||
		receipt.ConnectionID != 1 || b.contexts.Load() != b.deleted.Load() || parent.DiscoveryInventory().LDAP.Discovered {
		t.Fatal("late revoked pinned result/provenance was misrepresented", rows, receipt, err)
	}
}

func TestPinnedResolverCancellationAndDeadline(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(fmt.Sprint(deadline), func(t *testing.T) {
			b, a, _, parent := pinnedPeers(t, "tls")
			entered := make(chan struct{})
			resolver := &pinnedResolver{lookup: func(ctx context.Context, _ string) ([]string, error) {
				close(entered)
				<-ctx.Done()
				return nil, ctx.Err()
			}}
			options := pinA()
			options.Endpoint.Addresses, options.Resolver = nil, resolver
			client := pinClient(t, parent, options)
			ctx, cancel := context.WithCancel(t.Context())
			want := context.Canceled
			if deadline {
				cancel()
				ctx, cancel = context.WithTimeout(t.Context(), time.Second)
				want = context.DeadlineExceeded
			}
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := client.Search(ctx, brokerSearch()); done <- err }()
			<-entered
			if !deadline {
				cancel()
			}
			if err := <-done; !errors.Is(err, want) || a.dials.Load() != 0 || b.acquired.Load() != b.released.Load() {
				t.Fatal("canceled resolver work reached authentication or leaked lease", err)
			}
		})
	}
}
