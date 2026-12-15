package adclient_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/discovery"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/ldap/v3"
)

var errBrokerLocked = errors.New("synthetic broker locked")

// This external-package fixture deliberately imports no SDK internal/compat
// packages and creates no credential files. Its toy contexts test ownership and
// negotiation contracts, not Kerberos cryptography or native SSPI.
type broker struct {
	mu          sync.Mutex
	identity    adclient.AuthenticationIdentity
	validity    context.Context
	cancel      context.CancelCauseFunc
	locked      bool
	mode        string
	releaseHook func()
	services    map[string]bool
	acquired    atomic.Int32
	released    atomic.Int32
	contexts    atomic.Int32
	deleted     atomic.Int32
	tlsBound    atomic.Int32
	sealed      atomic.Int32
}

func newBroker(t *testing.T) *broker {
	t.Helper()
	b := &broker{identity: adclient.AuthenticationIdentity{Principal: "alice@EXAMPLE.TEST", Realm: "EXAMPLE.TEST", Generation: 1}}
	b.validity, b.cancel = context.WithCancelCause(context.Background())
	t.Cleanup(func() { b.mu.Lock(); defer b.mu.Unlock(); b.cancel(context.Canceled) })
	return b
}

func (b *broker) rotate(locked bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cancel(errBrokerLocked)
	b.locked = locked
	b.identity.Generation++
	b.validity, b.cancel = context.WithCancelCause(context.Background())
}

//nolint:ireturn // Implements the Authenticator contract.
func (b *broker) Acquire(ctx context.Context) (adclient.AuthenticationLease, error) {
	b.acquired.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.locked {
		return nil, errBrokerLocked
	}
	if b.mode == "nil-lease" {
		return nil, nil
	}
	return &brokerLease{owner: b, identity: b.identity, validity: b.validity, mode: b.mode}, nil
}

type brokerLease struct {
	owner    *broker
	identity adclient.AuthenticationIdentity
	validity context.Context
	mode     string
	released atomic.Bool
}

func (lease *brokerLease) Identity() (adclient.AuthenticationIdentity, error) {
	if lease.mode == "identity-error" {
		return adclient.AuthenticationIdentity{}, errBrokerLocked
	}
	return lease.identity, nil
}

func (lease *brokerLease) Context() context.Context {
	if lease.mode == "nil-validity" {
		return nil
	}
	if lease.mode == "immortal-validity" {
		return context.Background()
	}
	return lease.validity
}

func (lease *brokerLease) Release() {
	if lease.released.CompareAndSwap(false, true) {
		lease.owner.released.Add(1)
		lease.owner.mu.Lock()
		hook := lease.owner.releaseHook
		lease.owner.mu.Unlock()
		if hook != nil {
			hook()
		}
	} else {
		panic("operation lease released twice")
	}
}

//nolint:ireturn // Implements the AuthenticationLease contract.
func (lease *brokerLease) NewSecurityContext(ctx context.Context, spn string, state *tls.ConnectionState) (adldap.SecurityContext, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	lease.owner.mu.Lock()
	allowed := spn == "ldap/dc.example.test@EXAMPLE.TEST"
	if lease.owner.services != nil {
		allowed = lease.owner.services[spn]
	}
	lease.owner.mu.Unlock()
	if !allowed {
		return nil, fmt.Errorf("unexpected logical service identity %s", spn)
	}
	if state != nil {
		host := strings.Split(strings.TrimPrefix(spn, "ldap/"), "@")[0]
		if !state.HandshakeComplete || state.ServerName != host || len(state.VerifiedChains) == 0 {
			return nil, errors.New("channel binding did not receive verified TLS state")
		}
		lease.owner.tlsBound.Add(1)
	}
	if lease.mode == "nil-context" {
		return nil, nil
	}
	lease.owner.contexts.Add(1)
	value := &brokerContext{owner: lease.owner, mode: lease.mode, spn: spn}
	if lease.mode == "context-and-error" {
		return value, errBrokerLocked
	}
	return value, nil
}

type brokerContext struct {
	owner   *broker
	mode    string
	step    int
	deleted atomic.Bool
	spn     string
}

func (value *brokerContext) InitSecContext(spn string, input []byte) ([]byte, bool, error) {
	return value.InitSecContextWithOptions(spn, input, []int{2})
}

func (value *brokerContext) InitSecContextWithOptions(spn string, input []byte, options []int) ([]byte, bool, error) {
	if spn != value.spn || !slices.Contains(options, 2) {
		return nil, false, errors.New("mutual authentication was not required")
	}
	value.step++
	if value.mode == "mutual-failure" {
		return nil, false, errBrokerLocked
	}
	if value.step == 1 && len(input) == 0 {
		return []byte("init"), true, nil
	}
	if value.step == 2 && string(input) == "mutual" {
		return nil, false, nil
	}
	return nil, false, errors.New("unexpected context continuation")
}

func (*brokerContext) NegotiateSaslAuth(input []byte, authz string) ([]byte, error) {
	if string(input) != "layers" || authz != "" {
		return nil, errors.New("unexpected SASL offer")
	}
	return []byte("selected"), nil
}

func (value *brokerContext) ConfirmBind() error {
	if value.mode == "confirm-failure" {
		return errBrokerLocked
	}
	return nil
}

func (value *brokerContext) RequireConfidentiality() error {
	if value.mode == "no-confidentiality" {
		return errBrokerLocked
	}
	value.owner.sealed.Add(1)
	return nil
}
func (*brokerContext) SealLimits() (int, int, error) { return 65536, 65536, nil }
func (*brokerContext) Wrap(body []byte) ([]byte, error) {
	return append([]byte{0xa5}, body...), nil
}

func (*brokerContext) Unwrap(body []byte) ([]byte, error) {
	if len(body) == 0 || body[0] != 0xa5 {
		return nil, errors.New("invalid synthetic sealed record")
	}
	return append([]byte(nil), body[1:]...), nil
}

func (value *brokerContext) DeleteSecContext() error {
	if !value.deleted.CompareAndSwap(false, true) {
		return errors.New("security context deleted twice")
	}
	value.owner.deleted.Add(1)
	return nil
}

type brokerResolver struct{ queries atomic.Int32 }

func (r *brokerResolver) LookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	r.queries.Add(1)
	return name, []*net.SRV{{Target: "dc.example.test.", Port: 1389}}, ctx.Err()
}

func (*brokerResolver) LookupHost(ctx context.Context, _ string) ([]string, error) {
	return []string{"192.0.2.10"}, ctx.Err()
}
func (*brokerResolver) Invalidate(string) {}

type brokerPeer struct {
	t             *testing.T
	tls           *tls.Config
	trust         *adclient.Trust
	protection    string
	tcp           bool
	dials         atomic.Int32
	searches      atomic.Int32
	mutations     atomic.Int32
	mu            sync.Mutex
	connections   map[net.Conn]bool
	workers       sync.WaitGroup
	stop          chan struct{}
	beforeReply   func()
	address       string
	certificate   []byte
	entryReply    func(int64, *ber.Packet) []byte
	searchReply   func(int64, *ber.Packet) []byte
	mutationReply func(int64, *ber.Packet) []byte
}

func newBrokerPeer(t *testing.T, protection string) *brokerPeer {
	return newNamedBrokerPeer(t, protection, "dc.example.test", "192.0.2.10:1389")
}

func newNamedBrokerPeer(t *testing.T, protection, hostname, address string) *brokerPeer {
	t.Helper()
	return newNamedBrokerPeerTrust(t, protection, hostname, address, true)
}

func newNamedBrokerPeerTrust(t *testing.T, protection, hostname, address string, loadTrust bool) *brokerPeer {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic broker LDAP"},
		DNSNames: []string{hostname}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	var trust *adclient.Trust
	if loadTrust {
		trust, err = adclient.NewTrustFromPEM(adclient.TrustPolicy{}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		if err != nil {
			t.Fatal(err)
		}
	}
	peer := &brokerPeer{
		t: t, trust: trust, protection: protection, stop: make(chan struct{}), connections: make(map[net.Conn]bool),
		address: address, certificate: der,
		tls: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}},
	}
	t.Cleanup(func() {
		close(peer.stop)
		peer.mu.Lock()
		for connection := range peer.connections {
			_ = connection.Close()
		}
		peer.mu.Unlock()
		peer.workers.Wait()
	})
	return peer
}

func brokerMessage(id int64, tag ber.Tag, code int64, token string) []byte {
	result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	if token != "" {
		result.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 7, token, ""))
	}
	return brokerEnvelope(id, result).Bytes()
}

func brokerEnvelope(id int64, operation *ber.Packet) *ber.Packet {
	message := ber.NewSequence("")
	message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	message.AppendChild(operation)
	return message
}

func brokerEntry(id int64, base string) []byte {
	name, content := "mail", "alice@example.test"
	if base == "" {
		name, content = "defaultNamingContext", "DC=example,DC=test"
	}
	return brokerAttributeEntry(id, base, name, content)
}

func brokerAttributeEntry(id int64, base, name, content string) []byte {
	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "")
	entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, base, ""))
	attributes := ber.NewSequence("")
	attribute := ber.NewSequence("")
	attribute.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
	values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
	values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, content, ""))
	attribute.AppendChild(values)
	attributes.AppendChild(attribute)
	entry.AppendChild(attributes)
	return brokerEnvelope(id, entry).Bytes()
}

func (peer *brokerPeer) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if network != "tcp" || address != peer.address {
		return nil, fmt.Errorf("unexpected endpoint %s %s", network, address)
	}
	peer.dials.Add(1)
	var left, right net.Conn
	if peer.tcp {
		var err error
		left, right, err = brokerTCPPair(ctx)
		if err != nil {
			return nil, err
		}
	} else {
		left, right = net.Pipe()
	}
	peer.mu.Lock()
	peer.connections[right] = true
	peer.workers.Add(1)
	peer.mu.Unlock()
	go func() {
		defer peer.workers.Done()
		defer func() {
			_ = right.Close()
			peer.mu.Lock()
			delete(peer.connections, right)
			peer.mu.Unlock()
		}()
		peer.serve(right)
	}()
	return left, nil
}

// TLS certificate rejection can write an alert before reading the entire server
// flight. TCP buffers those simultaneous writes; net.Pipe deadlocks until expiry.
func brokerTCPPair(ctx context.Context) (net.Conn, net.Conn, error) {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, nil, err
	}
	deadline := time.Now().Add(10 * time.Second)
	if limit, ok := ctx.Deadline(); ok {
		deadline = limit
	}
	if deadlineErr := listener.SetDeadline(deadline); deadlineErr != nil {
		return nil, nil, errors.Join(deadlineErr, listener.Close())
	}
	left, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		return nil, nil, errors.Join(err, listener.Close())
	}
	right, err := listener.Accept()
	if err != nil {
		return nil, nil, errors.Join(err, left.Close(), listener.Close())
	}
	if err := listener.Close(); err != nil {
		return nil, nil, errors.Join(err, left.Close(), right.Close())
	}
	return left, right, nil
}

func (peer *brokerPeer) serve(raw net.Conn) {
	if err := raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		if !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			peer.t.Error(err)
		}
		return
	}
	stream := raw
	if peer.protection == "tls" {
		start, err := ber.ReadPacket(stream)
		if err != nil || start == nil || len(start.Children) < 2 || start.Children[1].Tag != 23 {
			return
		}
		if _, err := stream.Write(brokerMessage(1, 24, 0, "")); err != nil {
			return
		}
		secure := tls.Server(raw, peer.tls)
		if err := secure.Handshake(); err != nil {
			return
		}
		stream = secure
	}
	for i, token := range []string{"mutual", "layers", ""} {
		request, err := ber.ReadPacket(stream)
		if err != nil {
			return
		}
		if request == nil || len(request.Children) < 2 || request.Children[1].Tag != 0 {
			peer.t.Error("expected scoped SASL bind")
			return
		}
		code := int64(14)
		if i == 2 {
			code = 0
		}
		id, ok := request.Children[0].Value.(int64)
		if !ok {
			peer.t.Error("expected integer LDAP message ID")
			return
		}
		if _, err := stream.Write(brokerMessage(id, 1, code, token)); err != nil {
			return
		}
	}
	for {
		request := peer.readRequest(stream)
		if request == nil || len(request.Children) < 2 || request.Children[1].Tag == 2 {
			return
		}
		id, ok := request.Children[0].Value.(int64)
		if !ok {
			peer.t.Error("expected integer LDAP message ID")
			return
		}
		tag := request.Children[1].Tag
		if tag == ldap.ApplicationAddRequest || tag == ldap.ApplicationModifyRequest || tag == ldap.ApplicationDelRequest {
			if !peer.replyToMutation(stream, id, request) {
				return
			}
			continue
		}
		if tag != ldap.ApplicationSearchRequest {
			peer.t.Error("expected bounded LDAP search")
			return
		}
		peer.searches.Add(1)
		peer.mu.Lock()
		hook := peer.beforeReply
		entryReply := peer.entryReply
		searchReply := peer.searchReply
		peer.mu.Unlock()
		if hook != nil {
			hook()
		}
		base := request.Children[1].Children[0].Data.String()
		entry := brokerEntry(id, base)
		if entryReply != nil {
			entry = entryReply(id, request.Children[1])
		}
		done, err := ber.ReadPacket(bytes.NewReader(brokerMessage(id, 5, 0, "")))
		if err != nil || done == nil {
			peer.t.Error(err)
			return
		}
		if request.Children[1].Children[1].Value == int64(ldap.ScopeWholeSubtree) {
			controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
			controls.AppendChild(ldap.NewControlPaging(0).Encode())
			done.AppendChild(controls)
		}
		entry = append(entry, done.Bytes()...)
		if searchReply != nil {
			entry = searchReply(id, request)
		}
		if err := peer.writeReply(stream, entry); err != nil {
			return
		}
	}
}

// replyToMutation reports whether the peer should keep serving requests.
func (peer *brokerPeer) replyToMutation(stream net.Conn, id int64, request *ber.Packet) bool {
	peer.mutations.Add(1)
	peer.mu.Lock()
	reply, hook := peer.mutationReply, peer.beforeReply
	peer.mu.Unlock()
	if hook != nil {
		hook()
	}
	if reply == nil {
		peer.t.Error("unexpected mutation")
		return false
	}
	body := reply(id, request)
	return len(body) != 0 && peer.writeReply(stream, body) == nil
}

func (peer *brokerPeer) readRequest(stream io.Reader) *ber.Packet {
	if peer.protection == "gss_seal" {
		var header [4]byte
		if _, err := io.ReadFull(stream, header[:]); err != nil {
			return nil
		}
		n := binary.BigEndian.Uint32(header[:])
		if n < 2 || n > 65536 {
			peer.t.Error("invalid synthetic sealed request")
			return nil
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(stream, body); err != nil || body[0] != 0xa5 {
			return nil
		}
		stream = bytes.NewReader(body[1:])
	}
	request, err := ber.ReadPacket(stream)
	if err != nil {
		return nil
	}
	return request
}

func (peer *brokerPeer) writeReply(stream net.Conn, body []byte) error {
	if peer.protection == "gss_seal" {
		var records []byte
		for len(body) != 0 {
			size := min(len(body), 32768)
			record := make([]byte, 5+size)
			binary.BigEndian.PutUint32(record, uint32(1+size))
			record[4] = 0xa5
			copy(record[5:], body[:size])
			records = append(records, record...)
			body = body[size:]
		}
		body = records
	}
	_, err := stream.Write(body)
	return err
}

func brokerClient(t *testing.T, b *broker, peer *brokerPeer, edit func(*adclient.Options)) (*adclient.Client, *discovery.Locator) {
	t.Helper()
	locator, err := discovery.New(discovery.Options{Domain: "example.test", Resolver: &brokerResolver{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := locator.Close(context.Background()); closeErr != nil {
			t.Error(closeErr)
		}
	})
	options := adclient.Options{
		Locator: locator, Authentication: b, Principal: "alice@EXAMPLE.TEST", Realm: "example.test",
		Trust: peer.trust, Protection: peer.protection, DialContext: peer.dial,
	}
	if edit != nil {
		edit(&options)
	}
	owner, err := adclient.New(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := owner.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if owner.Credentials() != nil {
		t.Fatal("broker client manufactured a credential owner")
	}
	return owner, locator
}

func brokerSearch() *ldap.SearchRequest {
	return ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2, 0, false,
		"(objectClass=*)", []string{"defaultNamingContext"}, nil)
}

func TestBrokerPublicOpaqueAuthenticationAndGenerationReuse(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			b, peer := newBroker(t), newBrokerPeer(t, protection)
			owner, locator := brokerClient(t, b, peer, nil)
			if peer.dials.Load() != 0 || b.acquired.Load() != 0 {
				t.Fatal("constructor performed authentication/network work")
			}
			for range 2 {
				if rows, err := owner.Search(t.Context(), brokerSearch()); err != nil || len(rows) != 1 {
					t.Fatal(rows, err)
				}
			}
			selector, err := directory.UserBySAM("alice")
			if err != nil {
				t.Fatal(err)
			}
			if entry, err := owner.FindUnique(t.Context(), selector, []string{"mail"}); err != nil || entry == nil {
				t.Fatal(entry, err)
			}
			if peer.dials.Load() != 1 || b.acquired.Load() != 3 || b.released.Load() != 3 || b.contexts.Load() != 1 {
				t.Fatal("warm operations bypassed admission or failed session reuse",
					peer.dials.Load(), b.acquired.Load(), b.released.Load(), b.contexts.Load())
			}
			b.rotate(false)
			before := peer.searches.Load()
			if _, err := owner.FindUnique(t.Context(), selector, []string{"mail"}); err != nil {
				t.Fatal(err)
			}
			if peer.searches.Load() != before+2 {
				t.Fatal("credential change reused the old authenticated naming context")
			}
			if peer.dials.Load() != 2 || b.contexts.Load() != 2 || b.deleted.Load() != 1 {
				t.Fatal("changed generation reused stale authentication")
			}
			if err := owner.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if b.deleted.Load() != b.contexts.Load() || b.released.Load() != b.acquired.Load() {
				t.Fatal("Close leaked scoped authentication")
			}
			if locator.Inventory().Closed || b.validity.Err() != nil {
				t.Fatal("Close destroyed borrowed owners")
			}
			if protection == "tls" && b.tlsBound.Load() != 2 || protection == "gss_seal" && b.sealed.Load() != 2 {
				t.Fatal("verified channel binding/confidentiality path bypassed")
			}
		})
	}
}

func TestBrokerPrincipalMismatchAndWarmRevocation(t *testing.T) {
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	owner, _ := brokerClient(t, b, peer, nil)
	b.mu.Lock()
	b.identity.Principal = "other@EXAMPLE.TEST"
	b.mu.Unlock()
	if rows, err := owner.Search(t.Context(), brokerSearch()); !errors.Is(err, adclient.ErrIdentityMismatch) || rows != nil || peer.dials.Load() != 0 {
		t.Fatal("principal mismatch performed authenticated work", rows, err)
	}
	b.mu.Lock()
	b.identity.Principal = "alice@EXAMPLE.TEST"
	b.mu.Unlock()
	if _, err := owner.Search(t.Context(), brokerSearch()); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.cancel(errBrokerLocked)
	b.mu.Unlock()
	if rows, err := owner.Search(t.Context(), brokerSearch()); !errors.Is(err, adclient.ErrAuthenticationInvalidated) ||
		!errors.Is(err, errBrokerLocked) || rows != nil || peer.dials.Load() != 1 || b.deleted.Load() != 1 {
		t.Fatal("revoked warm session was admitted or not retired", rows, err)
	}
	b.rotate(true)
	if _, err := owner.Search(t.Context(), brokerSearch()); !errors.Is(err, errBrokerLocked) {
		t.Fatal("locked broker allowed an operation", err)
	}
	b.rotate(false)
	if _, err := owner.Search(t.Context(), brokerSearch()); err != nil || peer.dials.Load() != 2 {
		t.Fatal("replacement generation did not recover", err)
	}
}

func TestBrokerRejectsBrokenScopedContexts(t *testing.T) {
	for _, mode := range []string{"nil-context", "context-and-error", "mutual-failure", "confirm-failure", "no-confidentiality"} {
		t.Run(mode, func(t *testing.T) {
			b, peer := newBroker(t), newBrokerPeer(t, "gss_seal")
			b.mode = mode
			owner, _ := brokerClient(t, b, peer, nil)
			if rows, err := owner.Search(t.Context(), brokerSearch()); err == nil || rows != nil {
				t.Fatal("broken authentication produced success", rows, err)
			}
			if b.contexts.Load() != b.deleted.Load() || b.acquired.Load() != b.released.Load() || peer.searches.Load() != 0 {
				t.Fatal("failed setup leaked context/lease or dispatched search", b.contexts.Load(), b.deleted.Load())
			}
		})
	}
}

func TestBrokerLateRevocationRejectsResultsAfterHooks(t *testing.T) {
	for _, hook := range []string{"completed", "trace", "caller"} {
		t.Run(hook, func(t *testing.T) {
			b, peer := newBroker(t), newBrokerPeer(t, "tls")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var once sync.Once
			revoke := func() {
				once.Do(func() {
					if hook == "caller" {
						cancel()
					} else {
						b.mu.Lock()
						b.cancel(errBrokerLocked)
						b.mu.Unlock()
					}
				})
			}
			owner, _ := brokerClient(t, b, peer, func(options *adclient.Options) {
				if hook == "trace" {
					options.Hooks.Trace = func(_ context.Context, event observe.TraceEvent) {
						if event.Operation == "ad_search" && event.Phase == observe.TraceCompleted {
							revoke()
						}
					}
				} else {
					options.Hooks.Observe = func(_ context.Context, event observe.Event) {
						if event.Operation == "ad_search" {
							revoke()
						}
					}
				}
			})
			rows, err := owner.Search(ctx, brokerSearch())
			if err == nil || rows != nil || !errors.Is(err, context.Canceled) || b.deleted.Load() != 1 || b.released.Load() != 1 {
				t.Fatal("late invalidation/cancellation published success", rows, err)
			}
		})
	}
}

func TestBrokerMalformedLeasesAndConstraints(t *testing.T) {
	for _, mode := range []string{
		"nil-lease", "identity-error", "nil-validity", "immortal-validity",
		"zero-generation", "missing-principal", "bare-principal", "realm-mismatch", "principal-case",
	} {
		t.Run(mode, func(t *testing.T) {
			b, peer := newBroker(t), newBrokerPeer(t, "tls")
			b.mode = mode
			switch mode {
			case "zero-generation":
				b.identity.Generation = 0
			case "missing-principal":
				b.identity.Principal = ""
			case "bare-principal":
				b.identity.Principal = "alice"
			case "realm-mismatch":
				b.identity.Realm = "OTHER.TEST"
			case "principal-case":
				b.identity.Principal = "Alice@EXAMPLE.TEST"
			}
			owner, locator := brokerClient(t, b, peer, nil)
			if rows, err := owner.Search(t.Context(), brokerSearch()); err == nil || rows != nil || peer.dials.Load() != 0 ||
				locator.Inventory().LDAP.Discovered {
				t.Fatal("invalid broker lease reached discovery/authentication", rows, err)
			}
			want := int32(1)
			if mode == "nil-lease" {
				want = 0
			}
			if b.released.Load() != want {
				t.Fatal("malformed lease was not released exactly once", b.released.Load(), want)
			}
		})
	}
}

func TestBrokerGenerationCannotRollBackOrResurrect(t *testing.T) {
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	owner, _ := brokerClient(t, b, peer, nil)
	if _, err := owner.Search(t.Context(), brokerSearch()); err != nil {
		t.Fatal(err)
	}
	b.rotate(false)
	b.mu.Lock()
	b.identity.Generation = 1 // Invalid broker reuse of a canceled generation.
	b.mu.Unlock()
	if rows, err := owner.Search(t.Context(), brokerSearch()); !errors.Is(err, adclient.ErrAuthenticationInvalidated) || rows != nil {
		t.Fatal("broker resurrected canceled generation", rows, err)
	}
	b.rotate(false)
	if _, err := owner.Search(t.Context(), brokerSearch()); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.identity.Generation = 1
	b.mu.Unlock()
	if _, err := owner.Search(t.Context(), brokerSearch()); !errors.Is(err, adclient.ErrAuthenticationInvalidated) {
		t.Fatal("broker rolled generation backward", err)
	}
}

func TestBrokerAdmissionDenialAndSiblingIsolation(t *testing.T) {
	b, peer := newBroker(t), newBrokerPeer(t, "tls")
	first, shared := brokerClient(t, b, peer, nil)
	second, _ := brokerClient(t, b, peer, func(options *adclient.Options) { options.Locator = shared })
	for _, owner := range []*adclient.Client{first, second} {
		if _, err := owner.Search(t.Context(), brokerSearch()); err != nil {
			t.Fatal(err)
		}
	}
	b.mu.Lock()
	b.locked = true // Per-operation authorization, without a new bind.
	b.mu.Unlock()
	before := peer.searches.Load()
	if rows, err := first.Search(t.Context(), brokerSearch()); !errors.Is(err, errBrokerLocked) || rows != nil || peer.searches.Load() != before {
		t.Fatal("warm session bypassed broker authorization", rows, err)
	}
	b.mu.Lock()
	b.locked = false
	b.mu.Unlock()
	if _, err := second.Search(t.Context(), brokerSearch()); err != nil || peer.dials.Load() != 2 {
		t.Fatal("denial destroyed sibling's session", err)
	}
	if err := first.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Search(t.Context(), brokerSearch()); !errors.Is(err, adclient.ErrClosed) {
		t.Fatal("closed borrower admitted new work", err)
	}
	if _, err := second.Search(t.Context(), brokerSearch()); err != nil || peer.dials.Load() != 2 || shared.Inventory().Closed {
		t.Fatal("borrower Close destroyed shared owners or sibling", err)
	}
}

func TestBrokerActiveAndQueuedCancellationAndClose(t *testing.T) {
	for _, mode := range []string{"revocation", "caller", "deadline", "close"} {
		t.Run(mode, func(t *testing.T) {
			b, peer := newBroker(t), newBrokerPeer(t, "tls")
			owner, shared := brokerClient(t, b, peer, nil)
			if _, err := owner.Search(t.Context(), brokerSearch()); err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			peer.mu.Lock()
			peer.beforeReply = func() {
				once.Do(func() { close(entered) })
				select {
				case <-release:
				case <-peer.stop:
				}
			}
			peer.mu.Unlock()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "deadline" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 100*time.Millisecond)
				defer stop()
			}
			results := make(chan error, 2)
			go func() {
				rows, err := owner.Search(ctx, brokerSearch())
				if len(rows) != 0 {
					results <- errors.New("canceled operation returned data")
					return
				}
				results <- err
			}()
			<-entered
			switch mode {
			case "close":
				go func() { _, err := owner.Search(t.Context(), brokerSearch()); results <- err }()
				if err := owner.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "revocation":
				b.mu.Lock()
				b.cancel(errBrokerLocked)
				b.mu.Unlock()
			case "caller":
				cancel()
			}
			err := <-results
			switch mode {
			case "close":
				other := <-results
				if !brokerCloseError(err) || !brokerCloseError(other) {
					t.Fatal("Close did not cancel active/queued operations", err, other)
				}
			case "revocation":
				if !errors.Is(err, adclient.ErrAuthenticationInvalidated) || !errors.Is(err, errBrokerLocked) {
					t.Fatal("active revocation lost classification", err)
				}
			case "deadline":
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("earlier caller deadline lost", err)
				}
			default:
				if !errors.Is(err, context.Canceled) {
					t.Fatal("caller cancellation lost", err)
				}
			}

			close(release)
			if b.contexts.Load() != b.deleted.Load() || b.acquired.Load() != b.released.Load() || shared.Inventory().Closed {
				t.Fatal("cancellation/Close leaked contexts, leases or destroyed borrowed discovery")
			}
		})
	}
}

func brokerCloseError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, adclient.ErrClosed)
}
