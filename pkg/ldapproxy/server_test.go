package ldapproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

func prepare(t *testing.T, address string, trusted bool) *Server {
	t.Helper()
	s, err := Prepare(nil, config.EffectiveListener{Address: address, Transports: []string{"tcp"}, TrustedLocal: trusted},
		config.EffectiveLDAPProxy{SearchBases: []string{"DC=example,DC=test"}, AllowedAttributes: []string{"objectClass", "cn", "member", "sAMAccountName"}},
		filepath.Join(t.TempDir(), "private"), netutil.Limits{IOTimeout: 2 * time.Second, RequestTimeout: time.Second, ShutdownTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCacheScopesSeparateServerPoliciesOnSharedBackend(t *testing.T) {
	t.Parallel()

	backend := &Backend{}
	listener := config.EffectiveListener{
		Address: "127.0.0.1", Transports: []string{"tcp"}, TrustedLocal: true,
	}
	policy := config.EffectiveLDAPProxy{
		SearchBases: []string{"DC=example,DC=test"}, AllowedAttributes: []string{"cn"}, CacheEnabled: true,
	}
	first, err := PrepareWithBackend(nil, listener, policy, filepath.Join(t.TempDir(), "private"), netutil.Limits{}, backend)
	if err != nil {
		t.Fatal(err)
	}
	policy.AllowedAttributes = []string{"sn"}
	second, err := PrepareWithBackend(nil, listener, policy, filepath.Join(t.TempDir(), "private"), netutil.Limits{}, backend)
	if err != nil {
		t.Fatal(err)
	}
	a, _, _, err := backend.cacheScope(first.cacheOptions, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _, _, err := backend.cacheScope(second.cacheOptions, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("servers with different policies can share cached results")
	}
}

func fixture(t *testing.T, server *Server) string {
	return fixtureAuthorized(t, server, nil)
}

func fixtureAuthorized(t *testing.T, server *Server, user *authorization) string {
	t.Helper()
	network := "tcp4"
	if server.bound.Is6() {
		network = "tcp6"
	}
	listener, err := net.Listen(network, net.JoinHostPort(server.bound.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	work := netutil.NewWork(server.limits)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if !work.Add(conn) {
				if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				continue
			}
			go func() { defer work.Remove(conn); server.serveAuthorized(conn, work, user) }()
		}
	}()
	t.Cleanup(func() {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
		if err := work.Wait(); err != nil {
			t.Error(err)
		}
		<-done
		if connections, workers, bytes := work.Snapshot(); connections != 0 || workers != 0 || bytes != 0 {
			t.Errorf("endpoint resources retained: %d/%d/%d", connections, workers, bytes)
		}
	})
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("expected TCP listener address")
	}
	if address.IP.IsUnspecified() {
		if server.bound.Is6() {
			return "ldap://" + net.JoinHostPort("::1", strconv.Itoa(address.Port))
		}
		return "ldap://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(address.Port))
	}
	return "ldap://" + listener.Addr().String()
}

func dial(t *testing.T, address string) *ldap.Conn {
	t.Helper()
	conn, err := ldap.DialURL(address, ldap.DialWithDialer(&net.Dialer{Timeout: time.Second}))
	if err != nil {
		t.Fatal(err)
	}
	conn.SetTimeout(time.Second)
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	return conn
}

func root() *ldap.SearchRequest {
	return ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 1, false, "(objectClass=*)", []string{"supportedLDAPVersion", "supportedExtension", "supportedSASLMechanisms", "supportedControl"}, nil)
}

func search(base, filter string, attributes ...string) *ldap.SearchRequest {
	return ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 1, false, filter, attributes, nil)
}

func assertCode(t *testing.T, err error, code uint16) {
	t.Helper()
	if !ldap.IsErrorWithCode(err, code) {
		t.Fatalf("wanted LDAP code %d, got %v", code, err)
	}
}

func TestLocalLDAPCapabilitiesAndExplicitPhaseBoundaries(t *testing.T) {
	server := prepare(t, "127.0.0.1", true)
	conn := dial(t, fixture(t, server))
	result, err := conn.Search(root())
	if err != nil || len(result.Entries) != 1 || result.Entries[0].GetAttributeValue("supportedLDAPVersion") != "3" ||
		result.Entries[0].GetAttributeValue("supportedExtension") != StartTLSOID || len(result.Entries[0].GetAttributeValues("supportedControl")) != 0 ||
		len(result.Entries[0].GetAttributeValues("supportedSASLMechanisms")) != 0 {
		t.Fatal("advertised unimplemented capabilities or invalid rootDSE", err)
	}
	_, err = conn.Search(search("DC=example,DC=test", "(objectClass=*)", "cn"))
	assertCode(t, err, 52)
	assertCode(t, conn.Bind("user@example.test", "synthetic-secret"), 52)
	_, err = conn.Search(search("DC=example,DC=test", "(objectClass=*)", "cn"))
	assertCode(t, err, 50)
	if bindErr := conn.UnauthenticatedBind(""); bindErr != nil {
		t.Fatal("trusted-local anonymous context", bindErr)
	}
	_, err = conn.Search(search("DC=example,DC=test", "(objectClass=*)", "cn"))
	assertCode(t, err, 52)
	assertCode(t, conn.UnauthenticatedBind("user@example.test"), 49)
	_, err = conn.Search(search("DC=example,DC=test", "(objectClass=*)", "cn"))
	assertCode(t, err, 50)
}

func TestTrustedLocalQueryRestrictions(t *testing.T) {
	server := prepare(t, "127.0.0.1", true)
	conn := dial(t, fixture(t, server))
	for _, query := range []*ldap.SearchRequest{
		search("DC=foreign,DC=test", "(objectClass=*)", "cn"),
		search("DC=example,DC=test", "(objectClass=*)", "unicodePwd"),
		search("DC=example,DC=test", "(objectClass=*)", "MSLAPS-Password;binary"),
		search("DC=example,DC=test", "(unicodePwd=secret)", "cn"),
		search("DC=example,DC=test", "(objectClass=*)", "+"),
		search("DC=example,DC=test", "(unknownAttribute=secret)", "cn"),
	} {
		_, err := conn.Search(query)
		assertCode(t, err, 50)
	}
	for _, query := range []*ldap.SearchRequest{
		search("CN=Users,DC=example,DC=test", "(objectClass=*)", "*"),
		search("DC=example,DC=test", "(objectClass=*)"),
		search("DC=example,DC=test", "(cn=a*)", "cn"),
		search("DC=example,DC=test", "(&(cn=a)(!(cn=b)))", "cn"),
	} {
		_, err := conn.Search(query)
		assertCode(t, err, 52)
	}
	request := search("DC=example,DC=test", "(objectClass=*)", "cn")
	request.Controls = []ldap.Control{ldap.NewControlPaging(1)}
	_, err := conn.Search(request)
	assertCode(t, err, 12)
	assertCode(t, conn.Add(ldap.NewAddRequest("CN=unused,DC=example,DC=test", nil)), 53)
}

func TestStartTLSVerifiedUpgradeAndNoRepeat(t *testing.T) {
	server := prepare(t, "127.0.0.1", true)
	conn := dial(t, fixture(t, server))
	certificate, err := server.tls.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate.Leaf)
	if tlsErr := conn.StartTLS(&tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}); tlsErr != nil {
		t.Fatal("trusted generated certificate StartTLS", tlsErr)
	}
	if state, ok := conn.TLSConnectionState(); !ok || !state.HandshakeComplete || len(state.VerifiedChains) == 0 {
		t.Fatal("TLS upgrade did not verify generated identity")
	}
	result, err := conn.Search(root())
	if err != nil || len(result.Entries) != 1 || result.Entries[0].GetAttributeValue("supportedExtension") != "" {
		t.Fatal("StartTLS still advertised after upgrade", err)
	}
	_, err = conn.Search(search("DC=example,DC=test", "(objectClass=*)", "cn"))
	assertCode(t, err, 52)
	conn2 := dial(t, fixture(t, server))
	if err := conn2.StartTLS(&tls.Config{RootCAs: x509.NewCertPool(), ServerName: "localhost", MinVersion: tls.VersionTLS12}); err == nil {
		t.Fatal("self-signed certificate accepted without explicit trust")
	}
}

func TestNonLoopbackAndDisabledLocalCannotUseMachineContext(t *testing.T) {
	for _, server := range []*Server{prepare(t, "0.0.0.0", false), prepare(t, "127.0.0.1", false)} {
		conn := dial(t, fixture(t, server))
		if server.bound.IsUnspecified() {
			_, err := conn.Search(root())
			assertCode(t, err, 13)
			certificate, _ := server.tls.GetCertificate(&tls.ClientHelloInfo{})
			roots := x509.NewCertPool()
			roots.AddCert(certificate.Leaf)
			if err := conn.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost"}); err != nil {
				t.Fatal(err)
			}
		}
		assertCode(t, conn.UnauthenticatedBind(""), 48)
		_, err := conn.Search(search("DC=example,DC=test", "(objectClass=*)", "cn"))
		assertCode(t, err, 50)
	}
	for _, test := range []struct {
		bound, peer string
		expected    bool
	}{{"127.0.0.1", "127.0.0.2:99", true}, {"::1", "[::1]:99", true}, {"0.0.0.0", "127.0.0.1:99", false}, {"127.0.0.1", "192.0.2.1:99", false}} {
		if got := trustedLocal(netip.MustParseAddr(test.bound), stringAddress(test.peer), true); got != test.expected {
			t.Fatal("local eligibility ignored actual bind/peer", test)
		}
	}
}

type stringAddress string

func (a stringAddress) Network() string { return "tcp" }
func (a stringAddress) String() string  { return string(a) }

func TestConcurrentSearchesAreBoundedAndRestricted(t *testing.T) {
	server := prepare(t, "127.0.0.1", true)
	server.search = func(ctx context.Context, q Query) error {
		if q.Size != 1000 || len(q.Attributes) != len(server.attributes) {
			return errors.New("wildcard was not narrowed")
		}
		select {
		case <-time.After(10 * time.Millisecond):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	conn := dial(t, fixture(t, server))
	var workers sync.WaitGroup
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if _, err := conn.Search(search("DC=example,DC=test", "(objectClass=*)", "*")); err != nil {
				t.Error(err)
			}
		}()
	}
	workers.Wait()
}
