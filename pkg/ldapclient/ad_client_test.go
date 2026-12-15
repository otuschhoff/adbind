package ldapclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

func TestOptimizeSiteDNSPublishesOnlyLiveLookups(t *testing.T) {
	for _, mode := range []string{"success", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			tiers := dns.NewServerTierManager(nil, 0)
			domain := mode + ".site-optimization.invalid"
			const site = "Test, Site"
			prior := []string{"192.0.2.1"}
			tiers.SetSiteServers(domain, site, prior)
			left, right := net.Pipe()
			conn := ldap.NewConn(left, false)
			conn.Start()
			t.Cleanup(func() {
				if err := right.Close(); err != nil {
					t.Error(err)
				}
				if err := conn.Close(); err != nil {
					t.Error(err)
				}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			if err := right.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			server := make(chan error, 1)
			go func() { server <- replyToSiteServerSearch(right) }()
			client := &ADClient{dnsDomain: domain, baseDN: "DC=example,DC=invalid", conn: conn}
			calls := 0
			err := client.optimizeSiteDNS(ctx, site, func(ctx context.Context, name string) ([]string, error) {
				calls++
				if got, _ := ctx.Deadline(); got != deadline || name != "dc1."+domain {
					t.Errorf("target lookup deadline/name = %v/%q", got, name)
				}
				if mode == "canceled" {
					cancel()
				}
				return []string{"192.0.2.2"}, nil
			}, tiers)
			if serverErr := <-server; serverErr != nil {
				t.Fatal(serverErr)
			}
			if calls != 1 {
				t.Fatalf("host lookup count = %d, want 1", calls)
			}
			want := []string{"192.0.2.2"}
			if mode == "canceled" {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("optimization after cancellation = %v", err)
				}
				want = prior
			} else if err != nil {
				t.Fatal(err)
			}
			if got := tiers.SiteServers(domain, site); !slices.Equal(got, want) {
				t.Fatalf("published site servers = %v, want %v", got, want)
			}
			if conn.IsClosing() {
				t.Fatal("optimization closed the shared connection")
			}
		})
	}
}

func replyToSiteServerSearch(peer net.Conn) error {
	request, err := ber.ReadPacket(peer)
	if err != nil {
		return err
	}
	entryMessage := ber.NewSequence("message")
	id, ok := request.Children[0].Value.(int64)
	if !ok {
		return errors.New("invalid request message id")
	}
	entryMessage.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "entry")
	entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "CN=dc1,DC=example,DC=invalid", "dn"))
	entry.AppendChild(ber.NewSequence("attributes"))
	entryMessage.AppendChild(entry)
	if _, err := peer.Write(entryMessage.Bytes()); err != nil {
		return err
	}
	return writeTestLDAPResult(peer, id, ldap.ApplicationSearchResultDone, 0)
}

func TestPasswordAuthenticationRequiresTLS(t *testing.T) {
	config := ldapTLSConfig("dc.example.test.")
	if config.ServerName != "dc.example.test" || config.InsecureSkipVerify || config.MinVersion != tls.VersionTLS12 {
		t.Fatal("LDAP TLS configuration must enforce hostname verification and TLS 1.2")
	}
	for _, debug := range []bool{false, true} {
		client := &ADClient{serverHost: "must-not-dial.invalid", debugLDAP: debug}
		if conn, err := client.openAuthBindConn(); err == nil || conn != nil || !strings.Contains(err.Error(), "requires verified TLS") {
			t.Fatalf("plaintext connection = %v, %v", conn, err)
		}
	}
	if err := (&ADClient{}).AuthenticateUser("user", " "); err == nil || !strings.Contains(err.Error(), "empty password") {
		t.Fatalf("empty password: %v", err)
	}
	for _, config := range []*tls.Config{nil, {}, {ServerName: "localhost", InsecureSkipVerify: true}} {
		if conn, err := dialAuthBindConn("ldap://must-not-dial.invalid", config); err == nil || conn != nil {
			t.Fatal("insecure TLS configuration accepted")
		}
	}
}

func TestSearchCancellationLeavesSharedLDAPConnectionUsable(t *testing.T) {
	left, right := net.Pipe()
	conn := ldap.NewConn(left, false)
	conn.Start()
	t.Cleanup(func() {
		if closeErr := right.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		if closeErr := conn.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	entered := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		if _, err := ber.ReadPacket(right); err != nil {
			serverDone <- err
			return
		}
		close(entered)
		packet, err := ber.ReadPacket(right)
		if err != nil {
			serverDone <- err
			return
		}
		response := ber.NewSequence("LDAPMessage")
		response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, packet.Children[0].Value, "messageID"))
		done := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultDone, nil, "SearchResultDone")
		done.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, "resultCode"))
		done.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
		done.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
		response.AppendChild(done)
		_, err = right.Write(response.Bytes())
		serverDone <- err
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil)
	done := make(chan error, 1)
	go func() { _, err := ldaputil.SearchContext(ctx, conn, request); done <- err }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("search not sent")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled search hung")
	}
	if conn.IsClosing() {
		t.Fatal("shared connection closed on cancellation")
	}
	ctx, cancelSecond := context.WithTimeout(context.Background(), time.Second)
	defer cancelSecond()
	if _, err := ldaputil.SearchContext(ctx, conn, request); err != nil {
		t.Fatal("unrelated search failed", err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

func (dial dialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return dial(ctx, network, address)
}

func TestADClientSetupCancellation(t *testing.T) {
	for _, phase := range []string{"dial", "bind"} {
		t.Run(phase, func(t *testing.T) {
			entered := make(chan struct{})
			drained := make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			config := Config{Server: "ldap://operation.invalid:389", AllowAnonymousRootBind: true}
			config.Dialer = dialFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
				if phase == "dial" {
					close(entered)
					<-ctx.Done()
					close(drained)
					return nil, ctx.Err()
				}
				left, right := net.Pipe()
				go func() {
					defer func() {
						if err := right.Close(); err != nil {
							t.Errorf("close fixture pipe: %v", err)
						}
					}()
					defer close(drained)
					if _, err := ber.ReadPacket(right); err != nil {
						t.Errorf("read fixture bind packet: %v", err)
					}
					close(entered)
					if _, err := right.Read(make([]byte, 1)); err != nil && !errors.Is(err, io.EOF) {
						t.Errorf("read fixture bind drain: %v", err)
					}
				}()
				return left, nil
			})
			done := make(chan error, 1)
			go func() {
				client, err := NewADClientContext(ctx, nil, config)
				if client != nil {
					client.Close()
				}
				done <- err
			}()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("phase not started")
			}
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("cancelled setup succeeded")
				}
			case <-time.After(time.Second):
				t.Fatal("setup hung")
			}
			select {
			case <-drained:
			case <-time.After(time.Second):
				t.Fatal("setup resources leaked")
			}
		})
	}
}

func TestADClientSetupSocketDeadline(t *testing.T) {
	for _, tt := range []struct {
		name        string
		failAt      int
		bindCode    uint16
		failClose   bool
		wantBinds   int32
		wantChanges []bool
	}{
		{
			name: "setup install", failAt: 3, bindCode: ldap.LDAPResultSuccess,
			failClose: false, wantBinds: 0, wantChanges: []bool{false, true, false},
		},
		{
			name: "setup install and close", failAt: 3, bindCode: ldap.LDAPResultSuccess,
			failClose: true, wantBinds: 0, wantChanges: []bool{false, true, false},
		},
		{
			name: "setup clear and close", failAt: 4, bindCode: ldap.LDAPResultSuccess,
			failClose: true, wantBinds: 1, wantChanges: []bool{false, true, false, true},
		},
		{
			name: "bind rejection and close", failAt: 0, bindCode: ldap.LDAPResultInsufficientAccessRights,
			failClose: true, wantBinds: 1, wantChanges: []bool{false, true, false},
		},
		{
			name: "successful read after setup", failAt: 0, bindCode: ldap.LDAPResultSuccess,
			failClose: false, wantBinds: 1, wantChanges: []bool{false, true, false, true},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var binds, reads atomic.Int32
			peer := ldaptest.Start(nil, t, "deadline.example.test", func(packet *ber.Packet) []byte {
				switch packet.Children[1].Tag { //nolint:exhaustive // Only bind and search are expected on this fixture.
				case ldap.ApplicationBindRequest:
					binds.Add(1)
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, tt.bindCode)
				case ldap.ApplicationSearchRequest:
					reads.Add(1)
					return ldaptest.Search(packet, ldap.NewEntry("", map[string][]string{
						"defaultNamingContext": {"DC=example,DC=test"},
					}))
				default:
					t.Error("unexpected LDAP operation")
					return nil
				}
			})
			conn := &setupDeadlineConn{
				failAt: tt.failAt, failure: &net.OpError{Op: "set", Net: "tcp", Err: os.ErrPermission},
				cleared: make([]bool, 0, len(tt.wantChanges)),
			}
			if tt.failClose {
				conn.closeErr = &net.OpError{Op: "close", Net: "tcp", Source: nil, Addr: nil, Err: os.ErrInvalid}
			}
			var dials int
			cfg := Config{Server: peer.URL, Trust: peer.Trust, AllowAnonymousRootBind: true, ProxySearch: true}
			cfg.Dialer = dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
				dials++
				raw, err := peer.DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				conn.Conn = raw
				return conn, nil
			})
			deadline := time.Now().Add(4 * time.Second)
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			client, err := NewADClientContext(ctx, nil, cfg)
			cancel()
			if client != nil {
				t.Cleanup(client.Close)
			}
			setupFailed := tt.failAt != 0 || tt.bindCode != ldap.LDAPResultSuccess
			if setupFailed && (client != nil || err == nil || conn.closes.Load() != 1) {
				t.Errorf("failed setup: client=%t error=%v closes=%d", client != nil, err, conn.closes.Load())
			}
			if tt.failAt != 0 && !errors.Is(err, conn.failure) {
				t.Errorf("setup lost deadline error: %v", err)
			}
			if tt.bindCode != ldap.LDAPResultSuccess && !ldap.IsErrorWithCode(err, tt.bindCode) {
				t.Errorf("setup lost bind result: %v", err)
			}
			if tt.failClose && !errors.Is(err, conn.closeErr) {
				t.Errorf("setup lost close error: %v", err)
			}
			var wantReads int32
			if !setupFailed {
				if err != nil || client == nil || conn.closes.Load() != 0 {
					t.Fatalf("successful setup: client=%t error=%v closes=%d", client != nil, err, conn.closes.Load())
				}
				root := &ldap.SearchRequest{
					Scope: ldap.ScopeBaseObject, Filter: "(objectClass=*)",
					Attributes: []string{"defaultNamingContext"},
				}
				result, err := client.Search(root)
				if err != nil || result == nil || len(result.Entries) != 1 ||
					result.Entries[0].GetAttributeValue("defaultNamingContext") != "DC=example,DC=test" {
					t.Fatalf("read after clearing setup deadline: %v, %v", result, err)
				}
				wantReads = 1
			}
			if dials != 1 || !slices.Equal(conn.cleared, tt.wantChanges) || !conn.setupDeadline.Equal(deadline) ||
				binds.Load() != tt.wantBinds || reads.Load() != wantReads || peer.PlainOperations.Load() != 0 {
				t.Fatalf("dials=%d clears=%v setup deadline delta=%v binds=%d reads=%d plaintext=%d",
					dials, conn.cleared, conn.setupDeadline.Sub(deadline), binds.Load(), reads.Load(), peer.PlainOperations.Load())
			}
		})
	}
}

type setupDeadlineConn struct {
	net.Conn
	cleared       []bool
	setupDeadline time.Time
	failAt        int
	failure       error
	closeErr      error
	closes        atomic.Int32
}

func (c *setupDeadlineConn) SetDeadline(deadline time.Time) error {
	c.cleared = append(c.cleared, deadline.IsZero())
	if len(c.cleared) == 3 {
		c.setupDeadline = deadline
	}
	if len(c.cleared) == c.failAt {
		return c.failure
	}
	return c.Conn.SetDeadline(deadline)
}

func (c *setupDeadlineConn) Close() error {
	c.closes.Add(1)
	return errors.Join(c.Conn.Close(), c.closeErr)
}

func TestAuthBindSetupSocketDeadline(t *testing.T) {
	t.Run("setup deadline and close fail", func(t *testing.T) {
		t.Parallel()
		raw := new(setupDeadlineConn)
		raw.failAt = 3
		raw.failure = errors.New("injected auth deadline error")
		raw.closeErr = errors.New("injected auth close error")
		auth, err := dialAuthWithDeadlineFixture(t, raw, 0)
		if auth != nil || !errors.Is(err, raw.failure) || !errors.Is(err, raw.closeErr) || raw.closes.Load() != 1 {
			t.Errorf("failed auth setup: connection=%t error=%v closes=%d", auth != nil, err, raw.closes.Load())
		}
	})
	t.Run("successful protected bind", func(t *testing.T) {
		t.Parallel()
		raw := new(setupDeadlineConn)
		auth, err := dialAuthWithDeadlineFixture(t, raw, 1)
		if err != nil || auth == nil || raw.closes.Load() != 0 {
			t.Fatalf("auth setup: connection=%t error=%v closes=%d", auth != nil, err, raw.closes.Load())
		}
		if err := auth.Bind("CN=synthetic", "synthetic password"); err != nil {
			t.Fatal(err)
		}
	})
}

func dialAuthWithDeadlineFixture(t *testing.T, raw *setupDeadlineConn, wantBinds int32) (*authBindConn, error) {
	t.Helper()
	const host = "auth-deadline.example.test"
	peer := startAuthDeadlinePeer(t, host, wantBinds)
	trust, err := peer.Trust.TLSConfig(host)
	if err != nil {
		t.Fatal(err)
	}
	var dials int
	dialer := dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		dials++
		conn, dialErr := peer.DialContext(ctx, network, address)
		if dialErr != nil {
			return nil, dialErr
		}
		raw.Conn = conn
		return raw, nil
	})
	before := time.Now()
	auth, err := dialAuthBindConnContext(t.Context(), peer.URL, trust, dialer, nil)
	after := time.Now()
	if auth != nil {
		t.Cleanup(func() {
			if closeErr := auth.Conn.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		})
	}
	if dials != 1 || !slices.Equal(raw.cleared, []bool{false, true, false}) {
		t.Errorf("dials=%d clears=%v", dials, raw.cleared)
	}
	if raw.setupDeadline.Before(before.Add(ldapIOTimeout)) || raw.setupDeadline.After(after.Add(ldapIOTimeout)) {
		t.Errorf("auth deadline %v is outside the operation budget", raw.setupDeadline)
	}
	return auth, err
}

func startAuthDeadlinePeer(t *testing.T, host string, wantBinds int32) *ldaptest.Server {
	t.Helper()
	var binds atomic.Int32
	var peer *ldaptest.Server
	t.Cleanup(func() {
		if peer != nil && (binds.Load() != wantBinds || peer.PlainOperations.Load() != 0) {
			t.Errorf("binds=%d want=%d plaintext=%d", binds.Load(), wantBinds, peer.PlainOperations.Load())
		}
	})
	peer = ldaptest.Start(nil, t, host, func(packet *ber.Packet) []byte {
		if packet.Children[1].Tag != ldap.ApplicationBindRequest {
			t.Error("unexpected LDAP operation")
			return nil
		}
		binds.Add(1)
		return ldaptest.Result(packet, ldap.ApplicationBindResponse, ldap.LDAPResultSuccess)
	})
	return peer
}

type writeSignalConn struct {
	net.Conn
	entered chan struct{}
	once    sync.Once
}

func (conn *writeSignalConn) Write(data []byte) (int, error) {
	conn.once.Do(func() { close(conn.entered) })
	return conn.Conn.Write(data)
}

func TestOwnedAuthCloseInterruptsBlockedBindWrite(t *testing.T) {
	left, right := net.Pipe()
	defer func() {
		if err := right.Close(); err != nil {
			t.Errorf("close fixture pipe: %v", err)
		}
	}()
	raw := &writeSignalConn{Conn: left, entered: make(chan struct{})}
	ldapConn := ldap.NewConn(raw, false)
	ldapConn.Start()
	ldapConn.SetTimeout(2 * time.Second)
	conn := &authBindConn{Conn: ldapConn, raw: raw}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close LDAP connection: %v", err)
		}
	}()
	bound := make(chan error, 1)
	go func() { bound <- conn.Bind("CN=synthetic", "synthetic-secret") }()
	select {
	case <-raw.entered:
	case <-time.After(time.Second):
		t.Fatal("bind write not started")
	}
	closed := make(chan struct{})
	go func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close LDAP connection: %v", err)
		}
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("close waited for blocked dispatcher")
	}
	select {
	case err := <-bound:
		if err == nil {
			t.Fatal("blocked bind succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("bind worker leaked")
	}
}

func TestLDAPPacketCaptureOmitsPayloadAndCloses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	var records logging.RecordRegistry
	secret := []byte("synthetic-password-and-SASL-token")
	left, right := net.Pipe()
	defer func() {
		if err := right.Close(); err != nil {
			t.Errorf("close fixture pipe: %v", err)
		}
	}()
	conn, ok := newLoggingConn(nil, left, dir, &records).(*loggingConn)
	if !ok {
		t.Fatal("logging connection has unexpected type")
	}
	for split := 1; split < len(secret); split++ {
		conn.rx.Log(secret[:split])
		conn.rx.Log(secret[split:])
		conn.tx.Log(secret)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if conn.rx.file != nil || conn.tx.file != nil {
		t.Fatal("capture file descriptors not released")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.log"))
	if err != nil || len(files) != 2 {
		t.Fatalf("capture files: %v, %v", files, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Errorf("close capture root: %v", err)
		}
	}()
	for _, file := range files {
		handle, err := root.Open(filepath.Base(file))
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(handle)
		if closeErr := handle.Close(); closeErr != nil {
			t.Errorf("close capture file: %v", closeErr)
		}
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, secret) || bytes.Contains(data, []byte(hex.EncodeToString(secret))) || bytes.Contains(data, secret[:8]) || !bytes.Contains(data, []byte("payload=omitted")) {
			t.Fatal("capture leaked payload or lacks metadata")
		}
		assertPrivateCaptureFile(t, file)
	}
	failed := newPacketCapture(nil, "TX", t.TempDir(), &records)
	if failed.file != nil {
		t.Fatal("unsafe directory must disable capture, not fall back to stdout")
	}
	failed.Log(secret)
	if err := failed.Close(); err != nil {
		t.Errorf("close failed capture: %v", err)
	}
}

func TestAuthBindTLSVerification(t *testing.T) {
	for _, scenario := range []string{"trusted", "untrusted", "expired", "wrong-host", "trusted-domain", "refused", "wrong-password"} {
		t.Run(scenario, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			host := "dc.example.test"
			if scenario == "trusted-domain" {
				host = "dc.child.example.test"
			}
			cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			if scenario == "expired" {
				cert.NotAfter = time.Now().Add(-time.Minute)
			}
			der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			if scenario != "untrusted" {
				roots.AddCert(parsed)
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if closeErr := listener.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			})
			bound := make(chan bool, 1)
			go func() {
				wasBound := false
				defer func() { bound <- wasBound }()
				raw, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				defer func() {
					if closeErr := raw.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
						t.Error(closeErr)
					}
				}()
				if deadlineErr := raw.SetDeadline(time.Now().Add(5 * time.Second)); deadlineErr != nil {
					t.Error(deadlineErr)
					return
				}
				request, readErr := ber.ReadPacket(raw)
				if readErr != nil || len(request.Children) < 2 || request.Children[1].Tag != ldap.ApplicationExtendedRequest {
					return
				}
				resultCode := int64(0)
				if scenario == "refused" {
					resultCode = 53
				}
				messageID, ok := request.Children[0].Value.(int64)
				if !ok {
					t.Error("extended request has invalid message ID")
					return
				}
				if writeErr := writeTestLDAPResult(raw, messageID, ldap.ApplicationExtendedResponse, resultCode); writeErr != nil {
					t.Error(writeErr)
					return
				}
				if scenario == "refused" {
					return
				}
				secure := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12})
				if secure.Handshake() != nil {
					return
				}
				request, err = ber.ReadPacket(secure)
				if err != nil || len(request.Children) < 2 || request.Children[1].Tag != ldap.ApplicationBindRequest {
					return
				}
				wasBound = len(request.Children[1].Children) == 3 && request.Children[1].Children[2].Data.String() == "test-secret"
				if scenario == "wrong-password" {
					resultCode = ldap.LDAPResultInvalidCredentials
				}
				messageID, ok = request.Children[0].Value.(int64)
				if !ok {
					t.Error("bind request has invalid message ID")
					return
				}
				if writeErr := writeTestLDAPResult(secure, messageID, ldap.ApplicationBindResponse, resultCode); writeErr != nil {
					t.Error(writeErr)
				}
			}()
			if scenario == "wrong-host" {
				host = "other.example.test"
			}
			conn, err := dialAuthBindConn("ldap://"+listener.Addr().String(), &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12})
			wantSuccess := scenario == "trusted" || scenario == "trusted-domain" || scenario == "wrong-password"
			if !wantSuccess {
				if err == nil || conn != nil {
					t.Fatalf("insecure endpoint accepted: %v", err)
				}
				if got := <-bound; got != wantSuccess {
					t.Fatalf("password bind observed = %v, want %v", got, wantSuccess)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
					t.Error(closeErr)
				}
			}()
			state, ok := conn.TLSConnectionState()
			if !ok || !state.HandshakeComplete || len(state.VerifiedChains) == 0 {
				t.Fatal("connection lacks verified TLS")
			}
			bindErr := conn.Bind("cn=user", "test-secret")
			if scenario == "wrong-password" {
				if !ldap.IsErrorWithCode(bindErr, ldap.LDAPResultInvalidCredentials) {
					t.Fatalf("lost invalid-credentials status: %v", bindErr)
				}
			} else if bindErr != nil {
				t.Fatal(bindErr)
			}
			if got := <-bound; got != wantSuccess {
				t.Fatalf("password bind observed = %v, want %v", got, wantSuccess)
			}
		})
	}
}

func writeTestLDAPResult(conn net.Conn, messageID int64, tag ber.Tag, code int64) error {
	packet := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, messageID, ""))
	result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	packet.AppendChild(result)
	_, err := conn.Write(packet.Bytes())
	return err
}

// TestEntryToUserInfo tests the entryToUserInfo helper method
func TestEntryToUserInfo(t *testing.T) {
	client := &ADClient{
		baseDN:    "DC=example,DC=com",
		domain:    "EXAMPLE",
		dnsDomain: "example.com",
	}

	tests := []struct {
		name     string
		entry    *ldap.Entry
		expected UserInfo
		wantErr  bool
	}{
		{
			name: "User with all attributes",
			entry: ldap.NewEntry("CN=testuser,CN=Users,DC=example,DC=com", map[string][]string{
				"sAMAccountName":    {"testuser"},
				"uidNumber":         {"10001"},
				"gidNumber":         {"10002"},
				"displayName":       {"Test User"},
				"homeDirectory":     {"/fme/users/testuser"},
				"unixHomeDirectory": {"/home/testuser"},
				"loginShell":        {"/bin/bash"},
				"objectSid":         {"S-1-5-21-5-7-6-10001"},
				"distinguishedName": {"CN=testuser,CN=Users,DC=example,DC=com"},
			}),
			expected: UserInfo{
				Username:      "testuser",
				UID:           10001,
				GID:           10002,
				Gecos:         "Test User",
				HomeDirectory: "/fme/users/testuser",
				Shell:         "/bin/bash",
				DN:            "CN=testuser,CN=Users,DC=example,DC=com",
			},
		},
		{
			name:    "User without POSIX mapping fails",
			wantErr: true,
			entry: ldap.NewEntry("CN=minuser,CN=Users,DC=example,DC=com", map[string][]string{
				"sAMAccountName":    {"minuser"},
				"objectSid":         {""},
				"distinguishedName": {"CN=minuser,CN=Users,DC=example,DC=com"},
			}),
			expected: UserInfo{
				Username:      "minuser",
				HomeDirectory: "/home/minuser",
				Shell:         "/bin/bash",
				DN:            "CN=minuser,CN=Users,DC=example,DC=com",
			},
		},
		{
			name: "User with cn fallback for gecos",
			entry: ldap.NewEntry("CN=cnuser,CN=Users,DC=example,DC=com", map[string][]string{
				"sAMAccountName":    {"cnuser"},
				"cn":                {"CN User"},
				"uidNumber":         {"10003"},
				"gidNumber":         {"10003"},
				"distinguishedName": {"CN=cnuser,CN=Users,DC=example,DC=com"},
			}),
			expected: UserInfo{
				Username:      "cnuser",
				UID:           10003,
				GID:           10003,
				Gecos:         "CN User",
				HomeDirectory: "/home/cnuser",
				Shell:         "/bin/bash",
				DN:            "CN=cnuser,CN=Users,DC=example,DC=com",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := client.entryToUserInfo(tt.entry)
			if tt.wantErr {
				if err == nil || result != nil {
					t.Fatalf("unmapped user succeeded: %+v %v", result, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}

			if result.Username != tt.expected.Username {
				t.Errorf("Username = %q, want %q", result.Username, tt.expected.Username)
			}
			if result.UID != tt.expected.UID {
				t.Errorf("UID = %d, want %d", result.UID, tt.expected.UID)
			}
			if result.GID != tt.expected.GID {
				t.Errorf("GID = %d, want %d", result.GID, tt.expected.GID)
			}
			if result.Gecos != tt.expected.Gecos {
				t.Errorf("Gecos = %q, want %q", result.Gecos, tt.expected.Gecos)
			}
			if result.HomeDirectory != tt.expected.HomeDirectory {
				t.Errorf("HomeDirectory = %q, want %q", result.HomeDirectory, tt.expected.HomeDirectory)
			}
			if result.Shell != tt.expected.Shell {
				t.Errorf("Shell = %q, want %q", result.Shell, tt.expected.Shell)
			}
			if result.DN != tt.expected.DN {
				t.Errorf("DN = %q, want %q", result.DN, tt.expected.DN)
			}
		})
	}
}

// TestEntryToGroupInfo tests the entryToGroupInfo helper method
func TestEntryToGroupInfo(t *testing.T) {
	client := &ADClient{
		baseDN:    "DC=example,DC=com",
		domain:    "EXAMPLE",
		dnsDomain: "example.com",
	}

	tests := []struct {
		name     string
		entry    *ldap.Entry
		expected GroupInfo
		wantErr  bool
	}{
		{
			name: "Group with all attributes",
			entry: ldap.NewEntry("CN=testgroup,CN=Groups,DC=example,DC=com", map[string][]string{
				"sAMAccountName":    {"testgroup"},
				"gidNumber":         {"20001"},
				"objectSid":         {"S-1-5-21-5-7-6-20001"},
				"member":            {"CN=user1,CN=Users,DC=example,DC=com", "CN=user2,CN=Users,DC=example,DC=com"},
				"distinguishedName": {"CN=testgroup,CN=Groups,DC=example,DC=com"},
			}),
			expected: GroupInfo{
				Name:    "testgroup",
				GID:     20001,
				Members: []string{"CN=user1,CN=Users,DC=example,DC=com", "CN=user2,CN=Users,DC=example,DC=com"},
				DN:      "CN=testgroup,CN=Groups,DC=example,DC=com",
			},
		},
		{
			name:    "Group without POSIX mapping fails",
			wantErr: true,
			entry: ldap.NewEntry("CN=mingroup,CN=Groups,DC=example,DC=com", map[string][]string{
				"sAMAccountName":    {"mingroup"},
				"objectSid":         {""},
				"distinguishedName": {"CN=mingroup,CN=Groups,DC=example,DC=com"},
			}),
			expected: GroupInfo{
				Name:    "mingroup",
				Members: []string{},
				DN:      "CN=mingroup,CN=Groups,DC=example,DC=com",
			},
		},
		{
			name: "Group without members",
			entry: ldap.NewEntry("CN=emptygroup,CN=Groups,DC=example,DC=com", map[string][]string{
				"sAMAccountName":    {"emptygroup"},
				"gidNumber":         {"20003"},
				"distinguishedName": {"CN=emptygroup,CN=Groups,DC=example,DC=com"},
			}),
			expected: GroupInfo{
				Name:    "emptygroup",
				GID:     20003,
				Members: []string{},
				DN:      "CN=emptygroup,CN=Groups,DC=example,DC=com",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := client.entryToGroupInfo(tt.entry)
			if tt.wantErr {
				if err == nil || result != nil {
					t.Fatalf("unmapped group succeeded: %+v %v", result, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}

			if result.Name != tt.expected.Name {
				t.Errorf("Name = %q, want %q", result.Name, tt.expected.Name)
			}
			if result.GID != tt.expected.GID {
				t.Errorf("GID = %d, want %d", result.GID, tt.expected.GID)
			}
			if result.DN != tt.expected.DN {
				t.Errorf("DN = %q, want %q", result.DN, tt.expected.DN)
			}

			// Check members
			if len(result.Members) != len(tt.expected.Members) {
				t.Errorf("Members count = %d, want %d", len(result.Members), len(tt.expected.Members))
			} else {
				for i, member := range result.Members {
					if member != tt.expected.Members[i] {
						t.Errorf("Members[%d] = %q, want %q", i, member, tt.expected.Members[i])
					}
				}
			}
		})
	}
}

// TestExtractSID tests the extractSID helper method
func TestExtractSID(t *testing.T) {
	client := &ADClient{
		baseDN:    "DC=example,DC=com",
		domain:    "EXAMPLE",
		dnsDomain: "example.com",
	}

	tests := []struct {
		name     string
		sidBytes string
		want     string
	}{
		{
			name: "Valid SID bytes",
			sidBytes: string([]byte{
				0x01,                               // revision
				0x04,                               // sub-authority count
				0x00, 0x00, 0x00, 0x00, 0x00, 0x05, // identifier authority (5)
				0x15, 0x00, 0x00, 0x00, // 21
				0x05, 0x00, 0x00, 0x00, // 1
				0x07, 0x00, 0x00, 0x00, // 2
				0x06, 0x00, 0x00, 0x00, // 3
			}),
			want: "S-1-5-21-5-7-6",
		},
		{
			name:     "Empty SID bytes",
			sidBytes: "",
			want:     "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := client.extractSID(tt.sidBytes)
			if result != tt.want {
				t.Errorf("extractSID() = %q, want %q", result, tt.want)
			}
		})
	}
}

// TestUserInfoStructure tests the UserInfo struct
func TestUserInfoStructure(t *testing.T) {
	userInfo := UserInfo{
		Username:      "testuser",
		UID:           1000,
		GID:           1000,
		Gecos:         "Test User",
		HomeDirectory: "/home/testuser",
		Shell:         "/bin/bash",
		SID:           "S-1-5-21-123456789",
		DN:            "CN=testuser,DC=example,DC=com",
	}

	if userInfo.Username != "testuser" {
		t.Errorf("Username = %q, want %q", userInfo.Username, "testuser")
	}
	if userInfo.UID != 1000 {
		t.Errorf("UID = %d, want 1000", userInfo.UID)
	}
	if userInfo.GID != 1000 {
		t.Errorf("GID = %d, want 1000", userInfo.GID)
	}
	if userInfo.Gecos != "Test User" {
		t.Errorf("Gecos = %q, want %q", userInfo.Gecos, "Test User")
	}
	if userInfo.HomeDirectory != "/home/testuser" {
		t.Errorf("HomeDirectory = %q, want %q", userInfo.HomeDirectory, "/home/testuser")
	}
	if userInfo.Shell != "/bin/bash" {
		t.Errorf("Shell = %q, want %q", userInfo.Shell, "/bin/bash")
	}
}

// TestGroupInfoStructure tests the GroupInfo struct
func TestGroupInfoStructure(t *testing.T) {
	groupInfo := GroupInfo{
		Name:    "testgroup",
		GID:     2000,
		SID:     "S-1-5-21-987654321",
		Members: []string{"user1", "user2"},
		DN:      "CN=testgroup,DC=example,DC=com",
	}

	if groupInfo.Name != "testgroup" {
		t.Errorf("Name = %q, want %q", groupInfo.Name, "testgroup")
	}
	if groupInfo.GID != 2000 {
		t.Errorf("GID = %d, want 2000", groupInfo.GID)
	}
	if len(groupInfo.Members) != 2 {
		t.Errorf("Members count = %d, want 2", len(groupInfo.Members))
	}
}

// TestConfigStructure tests the Config struct
func TestConfigStructure(t *testing.T) {
	config := Config{
		Server:       "ldap://dc.example.com",
		BindDN:       "CN=svc,DC=example,DC=com",
		BindPassword: "password",
		BaseDN:       "DC=example,DC=com",
		UseTLS:       true,
		Domain:       "EXAMPLE",
		DNSDomain:    "example.com",
	}

	if config.Server != "ldap://dc.example.com" {
		t.Errorf("Server = %q", config.Server)
	}
	if config.BindDN != "CN=svc,DC=example,DC=com" {
		t.Errorf("BindDN = %q", config.BindDN)
	}
	if config.BaseDN != "DC=example,DC=com" {
		t.Errorf("BaseDN = %q", config.BaseDN)
	}
	if !config.UseTLS {
		t.Error("UseTLS = false, want true")
	}
	if config.Domain != "EXAMPLE" {
		t.Errorf("Domain = %q, want %q", config.Domain, "EXAMPLE")
	}
	if config.DNSDomain != "example.com" {
		t.Errorf("DNSDomain = %q, want %q", config.DNSDomain, "example.com")
	}
}
