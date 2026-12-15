package ldapproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

func TestIPv6LoopbackAndCaseInsensitiveRootDSE(t *testing.T) {
	probe, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	if closeErr := probe.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	server := prepare(t, "::1", true)
	client := dial(t, fixture(t, server))
	request := root()
	request.Filter = "(OBJECTCLASS=*)"
	if _, searchErr := client.Search(request); searchErr != nil {
		t.Fatal("IPv6/case-insensitive rootDSE failed", searchErr)
	}
	_, err = client.Search(search("DC=example,DC=test", "(objectClass=*)", "cn"))
	assertCode(t, err, 52)
}

func TestAttributeNarrowingAndAliasPolicy(t *testing.T) {
	server := prepare(t, "127.0.0.1", true)
	for _, attrs := range [][]string{{"1.1"}, {}, {"*", "cn", "CN", "*"}} {
		q := Query{BaseDN: "DC=example,DC=test", Attributes: attrs, Filter: []byte{0x87, 2, 'c', 'n'}}
		if err := server.restrict(&q); err != nil {
			t.Fatal(err)
		}
		if len(attrs) == 1 && attrs[0] == "1.1" {
			if len(q.Attributes) != 1 || q.Attributes[0] != "1.1" {
				t.Fatal("no-attribute selector became upstream all-attributes", q.Attributes)
			}
		} else if len(q.Attributes) != len(server.attributes) {
			t.Fatal("wildcard narrowing duplicated or omitted policy attributes", q.Attributes)
		}
	}
	client := dial(t, fixture(t, server))
	request := search("DC=example,DC=test", "(cn=*)", "cn")
	request.DerefAliases = ldap.DerefAlways
	_, err := client.Search(request)
	assertCode(t, err, 53)
}

func TestExactFilterComplexityThresholds(t *testing.T) {
	for _, test := range []struct {
		filter   string
		accepted bool
	}{
		{strings.Repeat("(!", 16) + "(cn=*)" + strings.Repeat(")", 16), true},
		{strings.Repeat("(!", 17) + "(cn=*)" + strings.Repeat(")", 17), false},
		{"(&" + strings.Repeat("(cn=*)", 255) + ")", true},
		{"(&" + strings.Repeat("(cn=*)", 256) + ")", false},
	} {
		packet, err := ldap.CompileFilter(test.filter)
		if err != nil {
			t.Fatal(err)
		}
		filter, _, err := take(packet.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		nodes := 0
		err = validateFilter(filter, 0, &nodes, func(string) bool { return true })
		if (err == nil) != test.accepted {
			t.Fatal("filter limit boundary mismatch", nodes, err)
		}
		if err != nil {
			code, _ := errorResult(err)
			if code != 11 {
				t.Fatal("filter overflow did not return adminLimitExceeded", err)
			}
		}
	}
}

func TestStartTLSPipelinedPlaintextNeverReachesSearch(t *testing.T) {
	server := prepare(t, "127.0.0.1", true)
	var called atomic.Bool
	server.search = func(context.Context, Query) error { called.Store(true); return nil }
	conn := rawDial(t, fixture(t, server))
	extended := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 23, nil, "extended")
	extended.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, StartTLSOID, "OID"))
	if _, err := conn.Write(append(envelope(1, extended).Bytes(), wireSearch(t, 2)...)); err != nil {
		t.Fatal(err)
	}
	reply(t, conn, 1, 0)
	var data [128]byte
	if _, err := conn.Read(data[:]); err == nil {
		t.Fatal("plaintext LDAP pipeline survived a required TLS handshake")
	}
	if called.Load() {
		t.Fatal("pipelined plaintext crossed StartTLS into directory work")
	}
}

func TestRepeatedStartTLSIsRefusedOnActualTLSStream(t *testing.T) {
	server := prepare(t, "127.0.0.1", true)
	raw := rawDial(t, fixture(t, server))
	extended := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 23, nil, "extended")
	extended.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, StartTLSOID, "OID"))
	writeWire(t, raw, envelope(1, extended).Bytes())
	reply(t, raw, 1, 0)
	cert, err := server.tls.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	secure := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost"})
	if err := secure.Handshake(); err != nil {
		t.Fatal(err)
	}
	writeWire(t, secure, envelope(2, extended).Bytes())
	reply(t, secure, 2, 1)
	writeWire(t, secure, wireSearch(t, 3))
	reply(t, secure, 3, 52)
}

func TestAllFailedBindFormsRemoveLocalAuthorization(t *testing.T) {
	for _, test := range []struct {
		name           string
		version        int64
		user, password string
		sasl           bool
		code           int64
	}{
		{"version", 2, "", "", false, 2},
		{"named-empty-password", 3, "user", "", false, 49},
		{"empty-name-password", 3, "", "synthetic", false, 49},
		{"sasl", 3, "", "", true, 7},
		{"password-limit", 3, "user", strings.Repeat("x", 65537), false, 11},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := prepare(t, "127.0.0.1", true)
			conn := rawDial(t, fixture(t, server))
			bind := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 0, nil, "bind")
			bind.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, 2, test.version, "version"))
			bind.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, 4, test.user, "name"))
			if test.sasl {
				auth := ber.Encode(ber.ClassContext, ber.TypeConstructed, 3, nil, "sasl")
				auth.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, 4, "GSSAPI", "mechanism"))
				bind.AppendChild(auth)
			} else {
				bind.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, test.password, "password"))
			}
			writeWire(t, conn, envelope(1, bind).Bytes())
			reply(t, conn, 1, test.code)
			writeWire(t, conn, wireSearch(t, 2))
			reply(t, conn, 2, 50)
		})
	}
}

func TestRequestDeadlineUnbindAndAdmission(t *testing.T) {
	t.Run("deadline", func(t *testing.T) {
		server := prepare(t, "127.0.0.1", true)
		server.limits.RequestTimeout = 40 * time.Millisecond
		server.search = func(ctx context.Context, _ Query) error { <-ctx.Done(); return ctx.Err() }
		conn := rawDial(t, fixture(t, server))
		writeWire(t, conn, wireSearch(t, 1))
		reply(t, conn, 1, 3)
	})
	t.Run("unbind", func(t *testing.T) {
		server := prepare(t, "127.0.0.1", true)
		started, canceled := make(chan struct{}), make(chan struct{})
		server.search = func(ctx context.Context, _ Query) error {
			close(started)
			<-ctx.Done()
			close(canceled)
			return ctx.Err()
		}
		conn := rawDial(t, fixture(t, server))
		writeWire(t, conn, wireSearch(t, 1))
		<-started
		writeWire(t, conn, envelope(2, ber.Encode(ber.ClassApplication, ber.TypePrimitive, 2, nil, "unbind")).Bytes())
		select {
		case <-canceled:
		case <-time.After(time.Second):
			t.Fatal("Unbind retained directory work")
		}
		var data [1]byte
		if n, err := conn.Read(data[:]); n != 0 || err == nil {
			t.Fatal("Unbind emitted a response or kept the socket open")
		}
	})
	t.Run("workers", func(t *testing.T) {
		server := prepare(t, "127.0.0.1", true)
		server.limits.MaxWorkers = 1
		client := dial(t, fixture(t, server))
		_, err := client.Search(search("DC=example,DC=test", "(cn=*)", "cn"))
		assertCode(t, err, 51)
	})
	t.Run("connections", func(t *testing.T) {
		server := prepare(t, "127.0.0.1", true)
		server.limits.MaxConnections = 1
		address := fixture(t, server)
		client := dial(t, address)
		if _, err := client.Search(root()); err != nil {
			t.Fatal(err)
		}
		second := rawDial(t, address)
		if _, err := second.Write(wireSearch(t, 1)); err == nil {
			var data [1]byte
			if n, err := second.Read(data[:]); n != 0 || err == nil {
				t.Fatal("connection admission limit exceeded")
			}
		}
	})
	t.Run("per-connection", func(t *testing.T) {
		server := prepare(t, "127.0.0.1", true)
		started := make(chan struct{}, 16)
		server.search = func(ctx context.Context, _ Query) error { started <- struct{}{}; <-ctx.Done(); return ctx.Err() }
		conn := rawDial(t, fixture(t, server))
		for id := int32(1); id <= 16; id++ {
			writeWire(t, conn, wireSearch(t, id))
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("bounded operation was not admitted", id)
			}
		}
		writeWire(t, conn, wireSearch(t, 17))
		reply(t, conn, 17, 51)
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestEndpointCIDRRejectsActualLoopbackPeer(t *testing.T) {
	server := prepare(t, "127.0.0.1", true)
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := probe.Addr().String()
	if closeErr := probe.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	endpoint := listeners.Endpoint{Service: "ldap", Address: netip.MustParseAddrPort(address), Transport: "tcp", Enabled: true}
	endpoint.AllowedClients = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	guard := new(netutil.LoopGuard)
	bound, err := server.StartEndpoint(context.Background(), endpoint, guard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := bound.Close(); err != nil {
			t.Error(err)
		}
	})
	conn := rawDial(t, "ldap://"+address)
	// A fast rejection may close the socket before the probe can be written.
	if _, err := conn.Write(wireSearch(t, 1)); err != nil {
		t.Logf("peer closed before probe write: %v", err)
	}
	var data [1]byte
	if n, err := conn.Read(data[:]); n != 0 || err == nil {
		t.Fatal("actual peer bypassed endpoint CIDR policy")
	}
	if err := bound.Close(); err != nil {
		t.Fatal(err)
	}
	if err := guard.Control("tcp4", address, nil); err != nil {
		t.Fatal("endpoint exclusion retained after drain", err)
	}
}
