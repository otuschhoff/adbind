// Package testldap supplies private synthetic protected-wire qualification peers.
// It is not a production LDAP service.
package testldap

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// Handler returns the wire responses to a request. An error ends the connection.
type Handler func(*ber.Packet) ([][]byte, error)

// Fixture owns a synthetic TLS peer and its test connections.
type Fixture struct {
	CA          []byte
	TLS         *tls.Config
	Handler     Handler
	t           testing.TB
	mu          sync.Mutex
	connections map[net.Conn]bool
	workers     sync.WaitGroup
	closed      bool
}

// New creates a peer with a private test CA and registers cleanup with t.
func New(t testing.TB, handler Handler) *Fixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic LDAP CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	encoded, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "dc.example.test"}, DNSNames: []string{"dc.example.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leaf, err := x509.CreateCertificate(rand.Reader, certificate, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &Fixture{
		CA:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: encoded}),
		TLS:     &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{leaf, encoded}, PrivateKey: key}}},
		Handler: handler, t: t, connections: map[net.Conn]bool{},
	}
	t.Cleanup(fixture.Close)
	return fixture
}

// DialContext connects to the fixture through an in-memory pipe, ignoring the network and address.
func (fixture *Fixture) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the dialer's original context error.
	}
	left, right := net.Pipe()
	if err := fixture.serve(right); err != nil {
		_ = left.Close()
		_ = right.Close()
		return nil, err
	}
	return left, nil
}

func (fixture *Fixture) serve(raw net.Conn) error {
	fixture.mu.Lock()
	if fixture.closed {
		fixture.mu.Unlock()
		return net.ErrClosed
	}
	fixture.connections[raw] = true
	fixture.workers.Add(1)
	fixture.mu.Unlock()
	go fixture.runConnection(raw)
	return nil
}

func (fixture *Fixture) runConnection(raw net.Conn) {
	defer fixture.workers.Done()
	defer func() {
		_ = raw.Close()
		fixture.mu.Lock()
		delete(fixture.connections, raw)
		fixture.mu.Unlock()
	}()
	secure := tls.Server(raw, fixture.TLS.Clone())
	if err := raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		fixture.t.Error(err)
		return
	}
	// Certificate rejection and cancellation are expected in some client tests.
	if err := secure.Handshake(); err != nil {
		return
	}
	for fixture.exchange(secure) {
	}
}

func (fixture *Fixture) exchange(secure *tls.Conn) bool {
	request, err := ber.ReadPacket(secure)
	if err != nil {
		return false
	}
	if len(request.Children) < 2 || len(request.Children) > 3 {
		fixture.t.Error("invalid LDAP fixture request")
		return false
	}
	if request.Children[1].Tag == 2 { // Unbind has no reply.
		return false
	}
	responses, err := fixture.Handler(request)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			fixture.t.Error(err)
		}
		return false
	}
	for _, response := range responses {
		if _, writeErr := io.Copy(secure, bytes.NewReader(response)); writeErr != nil {
			return false
		}
	}
	return true
}

// Listen enables separate-process consumers; the importing test owns the peer.
func (fixture *Fixture) Listen() string {
	fixture.t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fixture.t.Fatal(err)
	}
	fixture.workers.Add(1)
	go func() {
		defer fixture.workers.Done()
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			if err := fixture.serve(raw); err != nil {
				_ = raw.Close()
				return
			}
		}
	}()
	fixture.t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			fixture.t.Error(err)
		}
	})
	return listener.Addr().String()
}

// Close rejects new connections, closes active connections, and waits for workers.
func (fixture *Fixture) Close() {
	fixture.mu.Lock()
	fixture.closed = true
	for connection := range fixture.connections {
		_ = connection.Close()
	}
	fixture.mu.Unlock()
	fixture.workers.Wait()
}

// Message encodes an LDAP operation with its message ID and optional controls.
func Message(id int64, operation *ber.Packet, controls *ber.Packet) []byte {
	message := ber.NewSequence("LDAPMessage")
	message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
	message.AppendChild(operation)
	if controls != nil {
		message.AppendChild(controls)
	}
	return message.Bytes()
}

// Entry encodes a search result entry.
func Entry(id int64, dn string, attributes map[string][]string) []byte {
	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "entry")
	entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, "dn"))
	sequence := ber.NewSequence("attributes")
	for name, values := range attributes {
		attribute := ber.NewSequence("attribute")
		attribute.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "name"))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
		for _, value := range values {
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "value"))
		}
		attribute.AppendChild(set)
		sequence.AppendChild(attribute)
	}
	entry.AppendChild(sequence)
	return Message(id, entry, nil)
}

// Done encodes the final search result and optional controls.
func Done(id int64, code int64, controls *ber.Packet) []byte {
	result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 5, nil, "done")
	result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "code"))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matched"))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
	return Message(id, result, controls)
}

// RequestID extracts the integer message ID from a decoded LDAP request.
func RequestID(packet *ber.Packet) (int64, error) {
	if len(packet.Children) < 2 {
		return 0, fmt.Errorf("invalid LDAP fixture message")
	}
	id, ok := packet.Children[0].Value.(int64)
	if !ok {
		return 0, fmt.Errorf("invalid LDAP fixture message id")
	}
	return id, nil
}
