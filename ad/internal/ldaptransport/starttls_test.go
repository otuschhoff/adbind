package ldaptransport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func TestStartTLSResponseParserIsStrictAndBounded(t *testing.T) {
	valid := result(int64(1), ldap.ApplicationExtendedResponse, 0)
	length, header, err := elementLength(valid)
	if err != nil || length != len(valid)-header {
		t.Fatal("valid response fixture", err)
	}
	body := valid[header:]
	if err := validateStartTLSResponse(body); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{
		nil, body[:1], bytes.Repeat([]byte{0x30}, 100),
		append([]byte{2, 1, 2}, body[3:]...),
		append([]byte{2, 1, 1, 0x78, 0x80}, body[5:]...),
		append(bytes.Clone(body), 0),
		append(bytes.Clone(body[:len(body)-1]), 1),
	} {
		if err := validateStartTLSResponse(invalid); err == nil {
			t.Fatalf("malformed StartTLS response accepted: %x", invalid)
		}
	}
	// Short-form BER lengths must also honor elementLengthLimit.
	if _, _, limitErr := elementLengthLimit([]byte{berTagSequence, 50}, 10); limitErr == nil {
		t.Fatal("short-form BER length bypassed elementLengthLimit")
	}
	if _, _, envErr := readLDAPEnvelope(nil, maxStartTLSResponse); !errors.Is(envErr, ErrProxyProtocol) {
		t.Fatalf("readLDAPEnvelope(nil) err = %v, want ErrProxyProtocol", envErr)
	}
	if nilErr := negotiateStartTLS(nil); !errors.Is(nilErr, net.ErrClosed) {
		t.Fatalf("negotiateStartTLS(nil) err = %v, want net.ErrClosed", nilErr)
	}
}

func TestTLSHandshakeEOFRemainsAnOrdinaryOutage(t *testing.T) {
	trust, err := NewTrust(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	config, err := trust.TLSConfig("dc.example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, scheme := range []string{"ldap", "ldaps"} {
		client, peer := net.Pipe()
		go func() {
			defer func() { _ = peer.Close() }()
			if scheme == "ldap" {
				// Consume exactly the fixed StartTLS request, then accept it.
				request := make([]byte, 31)
				if _, err := io.ReadFull(peer, request); err != nil {
					return
				}
				_, _ = peer.Write(result(int64(1), ldap.ApplicationExtendedResponse, 0))
			}
			var header [5]byte
			if _, err := io.ReadFull(peer, header[:]); err == nil {
				body := make([]byte, int(header[3])<<8|int(header[4]))
				_, _ = io.ReadFull(peer, body)
			}
		}()
		conn, _, err := Dial(context.Background(), scheme+"://dc.example.test", config, pipeDialer{client}, nil)
		if conn != nil || err == nil || errors.Is(err, ErrProtection) {
			t.Fatalf("TLS handshake outage lost transport identity (%s): %v", scheme, err)
		}
		if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("TLS handshake did not retain IO error: %v", err)
		}
	}
}

func TestConfiguredIntermediateCompletesChainWithoutBecomingAnAnchor(t *testing.T) {
	root := newTestAuthority(t, nil)
	intermediate := newTestAuthority(t, root)
	certificate := intermediate.Server(t, "dc.example.test", nil)
	certificate.Certificate = certificate.Certificate[:1]
	server, count := serveTLSLDAP(t, "ldap", certificate, false)
	body := append(root.PEM(), intermediate.PEM()...)
	trust, err := NewTrustFromPEM(Policy{CAFile: "chain.pem"}, body)
	if err != nil {
		t.Fatal(err)
	}
	config, err := trust.TLSConfig("dc.example.test")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialFixture(context.Background(), server, config)
	if err != nil {
		t.Fatal("configured intermediate could not complete an anchored chain", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.UnauthenticatedBind(""); err != nil || count.Load() != 1 {
		t.Fatal("protected connection unusable after chain completion", err)
	}
}
