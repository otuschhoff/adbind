package ldapproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/ldapcert"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/ldap/v3"
)

type protectedFixtureSession struct {
	*fixtureSession
	conn *ldap.Conn
	t    *testing.T
}

func (s *protectedFixtureSession) Current() bool { return !s.conn.IsClosing() }
func (s *protectedFixtureSession) Search(ctx context.Context, q *ldap.SearchRequest) (*ldap.SearchResult, error) {
	s.calls.Add(1)
	return ldaputil.SearchBounded(ctx, s.conn, q, MaxFrame)
}

func (s *protectedFixtureSession) Close() {
	s.fixtureSession.Close()
	if err := s.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		s.t.Error(err)
	}
}

func protectedSessionFixture(t *testing.T, dc string, delayed bool, binds *atomic.Int32) *protectedFixtureSession {
	t.Helper()
	material, err := ldapcert.Provision(ldapcert.Options{Directory: filepath.Join(t.TempDir(), "private"), Hostname: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	t.Cleanup(func() {
		if closeErr := listener.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Error(closeErr)
		}
		wg.Wait()
	})
	go func() {
		defer wg.Done()
		raw, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() {
			if closeErr := raw.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				t.Error(closeErr)
			}
		}()
		if deadlineErr := raw.SetDeadline(time.Now().Add(3 * time.Second)); deadlineErr != nil {
			t.Error(deadlineErr)
			return
		}
		packet, readErr := ber.ReadPacket(raw)
		if readErr != nil {
			return
		}
		idValue, ok := packet.Children[0].Value.(int64)
		if !ok || idValue <= 0 || idValue > math.MaxInt32 {
			t.Error("invalid message id")
			return
		}
		id := int32(idValue)
		if packet.Children[1].Tag != ldap.ApplicationExtendedRequest {
			t.Error("application request preceded StartTLS")
			return
		}
		if _, writeErr := raw.Write(result(id, 0x78, 0, "", StartTLSOID)); writeErr != nil {
			return
		}
		secure := tls.Server(raw, material.TLSConfig())
		if handshakeErr := secure.Handshake(); handshakeErr != nil {
			return
		}
		bind, bindErr := ber.ReadPacket(secure)
		if bindErr != nil {
			return
		}
		if bind.Children[1].Tag != ldap.ApplicationBindRequest || bind.Children[1].Children[1].Value != "user-one" {
			t.Error("session was not bound as fixture user")
			return
		}
		binds.Add(1)
		bindID, ok := bind.Children[0].Value.(int64)
		if !ok || bindID <= 0 || bindID > math.MaxInt32 {
			t.Error("invalid bind message id")
			return
		}
		if _, writeErr := secure.Write(result(int32(bindID), 0x61, 0, "", "")); writeErr != nil {
			t.Error(writeErr)
			return
		}
		request, readPacketErr := ber.ReadPacket(secure)
		if readPacketErr != nil {
			return
		}
		if request.Children[1].Tag != ldap.ApplicationSearchRequest {
			t.Error("search hedge multiplied binds")
			return
		}
		attrs := request.Children[1].Children[7]
		if len(attrs.Children) != 1 || attrs.Children[0].Value != "cn" {
			t.Error("projection/cache attributes expanded restricted user query")
		}
		if delayed {
			time.Sleep(350 * time.Millisecond)
		}
		response := successfulEntry("visible")
		response.Entries[0].Attributes[0].ByteValues = [][]byte{[]byte("visible")}
		requestID, ok := request.Children[0].Value.(int64)
		if !ok || requestID <= 0 || requestID > math.MaxInt32 {
			t.Error("invalid search message id")
			return
		}
		body, readPacketErr := searchResult(int32(requestID), response, nil)
		if readPacketErr != nil {
			t.Error(readPacketErr)
			return
		}
		if _, writeErr := secure.Write(body); writeErr != nil {
			t.Error(writeErr)
			return
		}
		if _, readErr := ber.ReadPacket(secure); readErr != nil && !nettest.IsPeerClosed(readErr) {
			t.Error(readErr)
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(material.Certificate.Leaf)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, _, err := ldaptransport.DialProxy(ctx, "ldap://"+listener.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := conn.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if err := conn.Bind("user-one", "fixture-only-password"); err != nil {
		t.Fatal(err)
	}
	return &protectedFixtureSession{fixtureSession: &fixtureSession{dc: dc, identity: "user-one"}, conn: conn, t: t}
}

func TestProtectedUserSessionsHedgeWithoutAdditionalPasswordBinds(t *testing.T) {
	var binds atomic.Int32
	first := protectedSessionFixture(t, "dc1", true, &binds)
	second := protectedSessionFixture(t, "dc2", false, &binds)
	server := prepare(t, "127.0.0.1", true)
	var machine atomic.Int32
	server.backend = &Backend{machine: func() ([]readSession, error) { machine.Add(1); return nil, errors.New("must-not-use-machine") }}
	client := dial(t, fixtureAuthorized(t, server, &authorization{identity: "user-one", sessions: []readSession{first, second}}))
	start := time.Now()
	response, err := client.Search(search("DC=example,DC=test", "(cn=*)", "cn"))
	if err != nil || len(response.Entries) != 1 || !slices.Equal(response.Entries[0].GetAttributeValues("cn"), []string{"visible"}) {
		t.Fatal(response, err)
	}
	if elapsed := time.Since(start); elapsed < 95*time.Millisecond || elapsed > 300*time.Millisecond {
		t.Fatal("slow protected DC delayed the winner", elapsed)
	}
	if binds.Load() != 2 || machine.Load() != 0 || server.backend.Snapshot().Attempts != 2 {
		t.Fatal("hedge opened additional password/machine channels", binds.Load(), machine.Load())
	}
}
