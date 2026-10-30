package ldaptransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

func TestOperationOptionsRemainInstanceScoped(t *testing.T) {
	refused := errors.New("instance-owned remote policy")
	var checked atomic.Int32
	client, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	var closes atomic.Int32
	owned := &closeCounter{Conn: client, count: &closes}
	ctx := WithOptions(context.Background(), Options{
		DefaultDialer: pipeDialer{owned},
		CheckRemote: func(conn net.Conn) error {
			if conn != owned {
				t.Error("policy did not inspect the actual dialed transport")
			}
			checked.Add(1)
			return refused
		},
	})
	config := &tls.Config{ServerName: "dc.example.test", MinVersion: tls.VersionTLS12}
	conn, raw, err := Dial(ctx, "ldaps://dc.example.test", config, nil, nil)
	if conn != nil || raw != nil || !errors.Is(err, refused) || checked.Load() != 1 || closes.Load() != 1 {
		t.Fatalf("operation policy/cleanup: conn=%v raw=%v err=%v checks=%d closes=%d", conn, raw, err, checked.Load(), closes.Load())
	}
	outage := errors.New("independent operation")
	if _, _, err := Dial(context.Background(), "ldaps://dc.example.test", config, failingDialer{outage}, nil); !errors.Is(err, outage) || checked.Load() != 1 {
		t.Fatalf("operation policy escaped its context: %v, checks=%d", err, checked.Load())
	}
}

func TestDialOptionRejectsOversizedHeaderBeforeLDAPAllocation(t *testing.T) {
	authority := newTestAuthority(t, nil)
	certificate := authority.Server(t, "dc.example.test", nil)
	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate)
	config := &tls.Config{ServerName: "dc.example.test", MinVersion: tls.VersionTLS12, RootCAs: roots}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	raw, peer := net.Pipe()
	drained := make(chan struct{})
	t.Cleanup(func() {
		_ = raw.Close()
		_ = peer.Close()
		select {
		case <-drained:
		case <-time.After(3 * time.Second):
			t.Error("oversized-header peer did not drain")
		}
	})
	go func() {
		defer close(drained)
		secure := tls.Server(peer, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}})
		if err := secure.HandshakeContext(ctx); err != nil {
			return
		}
		if _, err := ber.ReadPacket(secure); err != nil {
			return
		}
		// The body alone is the whole frame budget. Keep the connection open
		// without a body: rejection must happen at the header, not at EOF.
		header := []byte{0x30, 0x84, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(header[2:], uint32(ProxyFrameLimit))
		if _, err := secure.Write(header); err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, secure)
	}()
	conn, _, err := Dial(WithOptions(ctx, Options{ProxyFrames: true}), "ldaps://dc.example.test", config, pipeDialer{raw}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	result := make(chan error, 1)
	go func() { result <- conn.UnauthenticatedBind("") }()
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), ErrProxyProtocol.Error()) {
			t.Fatalf("oversized LDAP header lost bounded-protocol rejection: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("LDAP reader waited for an oversized body instead of rejecting its header")
	}
}
