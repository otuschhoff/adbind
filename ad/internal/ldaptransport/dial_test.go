package ldaptransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/ldap/v3"
)

func result(id interface{}, tag ber.Tag, code int64, paging ...bool) []byte {
	message := ber.NewSequence("LDAPMessage")
	message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "messageID"))
	reply := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "result")
	reply.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "resultCode"))
	reply.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	reply.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
	message.AppendChild(reply)
	if len(paging) > 0 && paging[0] {
		controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
		controls.AppendChild(ldap.NewControlPaging(1).Encode())
		message.AppendChild(controls)
	}
	return message.Bytes()
}

func serveTLSLDAP(t *testing.T, scheme string, certificate tls.Certificate, reject bool) (string, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var application atomic.Int32
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = listener.Close()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Error("TLS LDAP fixture did not drain")
		}
	})
	go func() {
		defer close(done)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = raw.Close() }()
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
		if scheme == "ldap" && !fixtureStartTLS(raw, &application, reject) {
			return
		}
		secure := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}})
		if err := secure.Handshake(); err != nil {
			return
		}
		for {
			packet, err := ber.ReadPacket(secure)
			if err != nil {
				return
			}
			if len(packet.Children) < 2 {
				return
			}
			tag := packet.Children[1].Tag
			if tag == ldap.ApplicationUnbindRequest {
				return
			}
			application.Add(1)
			reply := ber.Tag(ldap.ApplicationSearchResultDone)
			if tag == ldap.ApplicationBindRequest {
				reply = ldap.ApplicationBindResponse
			}
			if _, err := secure.Write(result(packet.Children[0].Value, reply, 0, len(packet.Children) > 2)); err != nil {
				return
			}
		}
	}()
	return scheme + "://" + listener.Addr().String(), &application
}

func fixtureStartTLS(raw net.Conn, application *atomic.Int32, reject bool) bool {
	packet, err := ber.ReadPacket(raw)
	if err != nil {
		return false
	}
	if len(packet.Children) != 2 || packet.Children[1].Tag != ldap.ApplicationExtendedRequest {
		application.Add(1)
		return false
	}
	code := int64(0)
	if reject {
		code = 53
	}
	_, writeErr := raw.Write(result(packet.Children[0].Value, ldap.ApplicationExtendedResponse, code))
	return !reject && writeErr == nil
}

func TestTLSRequiresTrustBeforeDial(t *testing.T) {
	dialErr := errors.New("unexpected dial")
	for _, scheme := range []string{"ldap", "ldaps"} {
		t.Run(scheme, func(t *testing.T) {
			session, raw, err := Dial(t.Context(), scheme+"://dc.example.test", nil, failingDialer{err: dialErr}, nil)
			if session != nil || raw != nil || err == nil || errors.Is(err, dialErr) {
				t.Fatalf("missing trust must fail before dial: session=%v raw=%v err=%v", session, raw, err)
			}
		})
	}
}

type fixtureDialer struct{ address string }

func (d fixtureDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, d.address)
}

func dialFixture(ctx context.Context, server string, config *tls.Config) (*ldap.Conn, error) {
	endpoint, err := Endpoint(server)
	if err != nil {
		return nil, err
	}
	address := endpoint.Host
	endpoint.Host = net.JoinHostPort(config.ServerName, endpoint.Port())
	session, _, err := Dial(ctx, endpoint.String(), config, fixtureDialer{address}, nil)
	return session, err
}

func TestVerifiedTransportBeforeBindSearchAndPaging(t *testing.T) {
	for _, scheme := range []string{"ldap", "ldaps"} {
		t.Run(scheme, func(t *testing.T) {
			authority := newTestAuthority(t, nil)
			certificate := authority.Server(t, "dc.example.test", nil)
			server, count := serveTLSLDAP(t, scheme, certificate, false)
			trust, err := NewTrustFromPEM(Policy{CAFile: "synthetic.pem"}, authority.PEM())
			if err != nil {
				t.Fatal(err)
			}
			config, err := trust.TLSConfig("dc.example.test")
			if err != nil {
				t.Fatal(err)
			}
			conn, err := dialFixture(context.Background(), server, config)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if err := conn.UnauthenticatedBind(""); err != nil {
				t.Fatal(err)
			}
			request := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 1, false, "(objectClass=*)", []string{"supportedLDAPVersion"}, nil)
			if _, err := conn.Search(request); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.SearchWithPaging(request, 1); err != nil {
				t.Fatal(err)
			}
			if count.Load() != 3 {
				t.Fatalf("protected operations missing: %d", count.Load())
			}
		})
	}
}

func TestTLSFailuresNeverSendApplicationLDAP(t *testing.T) {
	authority := newTestAuthority(t, nil)
	for _, scenario := range []string{"unknown-ca", "hostname", "expired", "usage", "starttls-rejected", "intermediate-not-anchor"} {
		t.Run(scenario, func(t *testing.T) {
			issuer := authority
			body := authority.PEM()
			if scenario == "unknown-ca" {
				body = newTestAuthority(t, nil).PEM()
			}
			if scenario == "intermediate-not-anchor" {
				issuer = newTestAuthority(t, authority)
				body = issuer.PEM()
			}
			certificate := issuer.Server(t, "dc.example.test", func(c *x509.Certificate) {
				if scenario == "expired" {
					c.NotBefore = time.Now().Add(-2 * time.Hour)
					c.NotAfter = time.Now().Add(-time.Hour)
				}
				if scenario == "usage" {
					c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
				}
			})
			server, count := serveTLSLDAP(t, "ldap", certificate, scenario == "starttls-rejected")
			trust, err := NewTrustFromPEM(Policy{CAFile: "fixture.pem"}, body)
			if err != nil {
				t.Fatal(err)
			}
			host := "dc.example.test"
			if scenario == "hostname" {
				host = "wrong.example.test"
			}
			config, err := trust.TLSConfig(host)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := dialFixture(context.Background(), server, config)
			if conn != nil {
				_ = conn.Close()
			}
			if err == nil || !errors.Is(err, ErrProtection) || count.Load() != 0 {
				t.Fatalf("unprotected LDAP/failure classification: conn=%v err=%v app=%d", conn, err, count.Load())
			}
		})
	}
}

type failingDialer struct{ err error }

func (d failingDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, d.err
}

func TestTransportOutageIsNotCertificateRejection(t *testing.T) {
	trust, err := NewTrust(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	config, err := trust.TLSConfig("dc.example.test")
	if err != nil {
		t.Fatal(err)
	}
	outage := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("synthetic connection unavailable")}
	_, _, err = Dial(context.Background(), "ldap://dc.example.test", config, failingDialer{outage}, nil)
	if !errors.Is(err, outage) || errors.Is(err, ErrProtection) {
		t.Fatalf("outage was misclassified: %v", err)
	}
}

func TestTrustInputAndPolicyAreStrict(t *testing.T) {
	root := newTestAuthority(t, nil)
	for _, body := range [][]byte{nil, []byte("not a CA"), append(root.PEM(), []byte("secret trailing material")...), []byte("-----BEGIN CERTIFICATE-----\nmalformed\n-----END CERTIFICATE-----")} {
		if _, err := NewTrustFromPEM(Policy{CAFile: "fixture.pem"}, body); err == nil {
			t.Fatal("malformed trust accepted")
		}
	}
	for _, mode := range []string{"tls_gss_seal", "plaintext"} {
		if _, err := NewTrust(Policy{Protection: mode}); !errors.Is(err, ErrUnsupportedProtection) {
			t.Fatalf("unsupported confidentiality mode %s: %v", mode, err)
		}
	}
	if _, err := NewTrust(Policy{Revocation: "best-effort"}); err == nil {
		t.Fatal("ambiguous revocation policy accepted")
	}
	first, err := NewTrustFromPEM(Policy{CAFile: "fixture.pem"}, root.PEM())
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewTrustFromPEM(Policy{CAFile: "fixture.pem"}, root.PEM())
	if err != nil {
		t.Fatal(err)
	}
	if first.Fingerprint() != second.Fingerprint() {
		t.Fatal("stable trust changed fingerprint")
	}
	third, err := NewTrustFromPEM(Policy{CAFile: "fixture.pem"}, newTestAuthority(t, nil).PEM())
	if err != nil {
		t.Fatal(err)
	}
	if first.Fingerprint() == third.Fingerprint() {
		t.Fatal("changed CA ignored")
	}
	config, err := first.TLSConfig("dc.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if config.InsecureSkipVerify || config.MinVersion != tls.VersionTLS12 || config.ServerName != "dc.example.test" || config.VerifyConnection == nil {
		t.Fatal("verification disabled")
	}
	config.RootCAs = x509.NewCertPool()
	another, err := first.TLSConfig("dc.example.test")
	if err != nil || another == nil {
		t.Fatalf("creating second TLS config: %v", err)
	}
	if another.RootCAs.Equal(x509.NewCertPool()) {
		t.Fatal("mutable TLS config altered generation trust")
	}
}

type staticConnDialer struct{ conn net.Conn }

func (d staticConnDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.conn, nil
}

func TestDialNilConnAndWrapperAndNilTrackerGuards(t *testing.T) {
	trust, err := NewTrust(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	config, err := trust.TLSConfig("dc.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, dialErr := Dial(t.Context(), "ldap://dc.example.test", config, failingDialer{nil}, nil); dialErr == nil {
		t.Fatal("expected error when dialer returns (nil, nil)")
	}

	clientConn, serverConn := net.Pipe()
	defer func() { _ = serverConn.Close() }()
	if _, _, wrapErr := Dial(t.Context(), "ldap://dc.example.test", config, staticConnDialer{clientConn}, func(net.Conn) net.Conn { return nil }); wrapErr == nil {
		t.Fatal("expected error when socket wrapper returns nil")
	}

	var nilTracker *MutationTracker
	nilTracker.Begin(0, 0, nil)
	nilTracker.RecordError(errors.New("ignored"))
	if sent, replied, code, cause := nilTracker.Finish(); sent || replied || code != 0 || cause != nil {
		t.Fatalf("nilTracker.Finish() = (%v, %v, %d, %v)", sent, replied, code, cause)
	}

	// Draining boundedLDAPConn releases c.frame so idle sessions do not pin large frames.
	clientPipe, serverPipe := net.Pipe()
	defer func() { _ = clientPipe.Close() }()
	defer func() { _ = serverPipe.Close() }()
	bc := &boundedLDAPConn{Conn: clientPipe, frame: []byte{1, 2, 3, 4}}
	out := make([]byte, 4)
	if n, readErr := bc.Read(out); readErr != nil || n != 4 || bc.frame != nil {
		t.Fatalf("boundedLDAPConn.Read drained = (%d, %v, frame=%v)", n, readErr, bc.frame)
	}

	// Guard nil net.Conn on ProxyFrames, nil ctx on WithOptions, and nil/zero Trust.
	nilFramed := ProxyFrames(nil)
	if _, err := nilFramed.Read(out); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ProxyFrames(nil).Read err = %v, want net.ErrClosed", err)
	}
	if _, err := nilFramed.Write(out); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ProxyFrames(nil).Write err = %v, want net.ErrClosed", err)
	}
	if err := nilFramed.Close(); err != nil {
		t.Fatalf("ProxyFrames(nil).Close err = %v, want nil", err)
	}
	var nilCtx context.Context
	if WithOptions(nilCtx, Options{ProxyFrames: true}) == nil {
		t.Fatal("WithOptions(nil) returned nil context")
	}
	var nilTrust *Trust
	if nilTrust.Fingerprint() != ([32]byte{}) || nilTrust.Policy() != (Policy{}) {
		t.Fatal("nil Trust accessors should return zero values")
	}
	if _, err := (&Trust{}).TLSConfig("dc.example.test"); err == nil {
		t.Fatal("zero-value Trust.TLSConfig should fail without roots")
	}
	if _, err := trust.TLSConfig("dc\t.example.test"); err == nil {
		t.Fatal("TLSConfig accepted control character in host")
	}
	if _, err := trust.TLSConfig("dc example.test"); err == nil {
		t.Fatal("TLSConfig accepted space in host")
	}
}
