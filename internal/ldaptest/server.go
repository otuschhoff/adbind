package ldaptest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

// Server describes a loopback LDAP test fixture, including its advertised URL,
// dial address, TLS trust material, and connection and plaintext counters.
type Server struct {
	URL             string
	Trust           *ldaptransport.Trust
	CAPEM           []byte
	Address         string
	Active, Closed  atomic.Int32
	PlainOperations atomic.Int32
}

// DialContext ignores the supplied address and dials the fixture's address.
// The caller must close a successful connection.
func (s *Server) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, s.Address)
	if err != nil {
		return nil, fmt.Errorf("dial loopback LDAP fixture: %w", err)
	}
	return conn, nil
}

// Start sets up a loopback LDAP fixture that expects a StartTLS exchange before
// calling handler. Host sets the advertised URL and certificate name. Handlers
// may run concurrently across connections and can return nil to send no reply.
// Setup failures fail the test, and test cleanup closes the fixture.
func Start(appLogger *logging.Logger, t testing.TB, host string, handler func(*ber.Packet) []byte) *Server {
	return startProtocolServer(appLogger, t, host, func(s *Server, raw net.Conn, certificate tls.Certificate) {
		first, err := ber.ReadPacket(raw)
		if err != nil {
			return
		}
		if first.Children[1].Tag != ldap.ApplicationExtendedRequest {
			s.PlainOperations.Add(1)
			return
		}
		if _, err := raw.Write(Result(first, ldap.ApplicationExtendedResponse, 0)); err != nil {
			return
		}
		secure := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
		if err := secure.Handshake(); err != nil {
			return
		}
		serveLDAPRequests(secure, handler)
	})
}

// StartLDAPS starts a direct-TLS peer on loopback. A handler can send several
// wire messages per request. Errors end the connection; cancellation does not
// fail the test.
func StartLDAPS(t testing.TB, host string, handler func(*ber.Packet) ([][]byte, error)) *Server {
	t.Helper()
	server := startProtocolServer(nil, t, host, func(_ *Server, raw net.Conn, certificate tls.Certificate) {
		secure := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{certificate},
			MinVersion:   tls.VersionTLS12,
		})
		if err := secure.Handshake(); err != nil {
			return
		}
		for serveLDAPSRequest(t, secure, handler) {
		}
	})
	server.URL = "ldaps:" + strings.TrimPrefix(server.URL, "ldap:")
	return server
}

func serveLDAPSRequest(t testing.TB, secure *tls.Conn, handler func(*ber.Packet) ([][]byte, error)) bool {
	t.Helper()
	request, err := ber.ReadPacket(secure)
	if err != nil {
		return false
	}
	if len(request.Children) < 2 || len(request.Children) > 3 {
		t.Error("invalid LDAP fixture request")
		return false
	}
	if request.Children[1].Tag == ldap.ApplicationUnbindRequest {
		return false
	}
	responses, err := handler(request)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
		return false
	}
	for _, response := range responses {
		if _, err := secure.Write(response); err != nil {
			return false
		}
	}
	return true
}

func serveLDAPRequests(secure *tls.Conn, handler func(*ber.Packet) []byte) {
	for {
		packet, err := ber.ReadPacket(secure)
		if err != nil {
			return
		}
		response := handler(packet)
		if response == nil {
			continue
		}
		if _, err := secure.Write(response); err != nil {
			return
		}
	}
}

type protocolServerState struct {
	server      *Server
	certificate tls.Certificate
	serve       func(*Server, net.Conn, tls.Certificate)
	wg          sync.WaitGroup
	mu          sync.Mutex
	connections map[net.Conn]bool
	stopped     bool
}

func (st *protocolServerState) isStopped() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.stopped
}

func (st *protocolServerState) acceptLoop(t testing.TB, listener net.Listener) {
	for {
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		st.mu.Lock()
		if st.stopped {
			st.mu.Unlock()
			closeFixtureSocket(t, raw)
			return
		}
		st.connections[raw] = true
		st.mu.Unlock()
		st.server.Active.Add(1)
		st.wg.Go(func() {
			defer func() {
				closeFixtureSocket(t, raw)
				st.mu.Lock()
				delete(st.connections, raw)
				st.mu.Unlock()
				st.server.Active.Add(-1)
				st.server.Closed.Add(1)
			}()
			if setFixtureDeadline(t, raw, st.isStopped) {
				st.serve(st.server, raw, st.certificate)
			}
		})
	}
}

func startProtocolServer(appLogger *logging.Logger, t testing.TB, host string, serve func(*Server, net.Conn, tls.Certificate)) *Server {
	t.Helper()
	authority := testcert.NewAuthority(t, nil)
	certificate := authority.Server(t, host, func(cert *x509.Certificate) {
		setFixtureCertificateIP(cert, host)
	})
	trust, err := ldaptransport.NewTrustFromPEM(appLogger, ldaptransport.Policy{}, authority.PEM())
	if err != nil {
		t.Fatal(err)
	}
	listener, port := listenProtocolServer(t)
	s := &Server{URL: "ldap://" + net.JoinHostPort(host, port), Trust: trust, CAPEM: authority.PEM(), Address: listener.Addr().String()}
	st := &protocolServerState{server: s, certificate: certificate, serve: serve, connections: make(map[net.Conn]bool)}
	st.wg.Go(func() { st.acceptLoop(t, listener) })
	t.Cleanup(func() {
		st.mu.Lock()
		st.stopped = true
		st.mu.Unlock()
		closeFixtureSocket(t, listener)
		st.mu.Lock()
		closeFixtureConnections(t, st.connections)
		st.mu.Unlock()
		awaitFixtureDrain(t, &st.wg)
	})
	return s
}

func setFixtureCertificateIP(cert *x509.Certificate, host string) {
	if address := net.ParseIP(host); address != nil {
		cert.IPAddresses, cert.DNSNames = []net.IP{address}, nil
	}
}

func closeFixtureConnections(t testing.TB, connections map[net.Conn]bool) {
	t.Helper()
	for raw := range connections {
		closeFixtureSocket(t, raw)
	}
}

func awaitFixtureDrain(t testing.TB, wg *sync.WaitGroup) {
	t.Helper()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("TLS fixture failed to drain")
	}
}

func listenProtocolServer(t testing.TB) (net.Listener, string) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		if closeErr := listener.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal(err)
	}
	return listener, port
}

func setFixtureDeadline(t testing.TB, raw net.Conn, isStopped func() bool) bool {
	t.Helper()
	if err := raw.SetDeadline(time.Now().Add(35 * time.Second)); err != nil {
		if !isStopped() || !errors.Is(err, net.ErrClosed) {
			t.Errorf("set LDAP fixture deadline: %v", err)
		}
		return false
	}
	return true
}

func closeFixtureSocket(t testing.TB, socket interface{ Close() error }) {
	t.Helper()
	if err := socket.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("close LDAP fixture socket: %v", err)
	}
}

// Result encodes an LDAP result using the request's message ID and an empty diagnostic.
func Result(request *ber.Packet, tag ber.Tag, code uint16) []byte {
	return ResultWithDiagnostic(request, tag, code, "")
}

// ResultWithDiagnostic encodes an LDAP result with the request's message ID,
// the supplied application tag and result code, and diagnostic text.
func ResultWithDiagnostic(request *ber.Packet, tag ber.Tag, code uint16, diagnostic string) []byte {
	message := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, request.Children[0].Value, ""))
	result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, diagnostic, ""))
	message.AppendChild(result)
	return message.Bytes()
}

// Search encodes the entries in order, followed by a successful SearchResultDone
// without response controls. All messages reuse the request's message ID.
func Search(request *ber.Packet, entries ...*ldap.Entry) []byte {
	return SearchWithControls(request, nil, entries...)
}

// SearchWithControls encodes the entries and a successful SearchResultDone
// with the request's message ID. Response controls go on the final message only.
func SearchWithControls(request *ber.Packet, controls []ldap.Control, entries ...*ldap.Entry) []byte {
	var response []byte
	for _, entry := range entries {
		message := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, request.Children[0].Value, ""))
		result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
		result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, entry.DN, ""))
		attributes := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		for _, attribute := range entry.Attributes {
			attr := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, attribute.Name, ""))
			values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
			for _, value := range attribute.Values {
				values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, ""))
			}
			attr.AppendChild(values)
			attributes.AppendChild(attr)
		}
		result.AppendChild(attributes)
		message.AppendChild(result)
		response = append(response, message.Bytes()...)
	}
	done, err := ber.DecodePacketErr(Result(request, ldap.ApplicationSearchResultDone, 0))
	if err != nil {
		panic(err)
	}
	if len(controls) == 0 {
		return append(response, done.Bytes()...)
	}
	envelope := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	envelope.AppendChild(done.Children[0])
	envelope.AppendChild(done.Children[1])
	options := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
	for _, control := range controls {
		options.AppendChild(control.Encode())
	}
	envelope.AppendChild(options)
	return append(response, envelope.Bytes()...)
}

// BindPassword extracts the name and password from a simple bind request.
// It expects a decoded LDAP message with an operation and returns an error
// for a non-simple bind or non-string name. The password aliases the packet
// buffer; copy it if the buffer will be reused.
func BindPassword(request *ber.Packet) (string, []byte, error) {
	if request.Children[1].Tag != ldap.ApplicationBindRequest || len(request.Children[1].Children) != 3 {
		return "", nil, errors.New("not a simple Bind")
	}
	fields := request.Children[1].Children
	if fields[2].ClassType != ber.ClassContext || fields[2].Tag != 0 {
		return "", nil, errors.New("not a simple Bind")
	}
	name, ok := fields[1].Value.(string)
	if !ok {
		return "", nil, errors.New("not a Bind name")
	}
	return name, fields[2].Data.Bytes(), nil
}
