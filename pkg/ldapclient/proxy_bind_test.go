package ldapclient

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/ldap/v3"
)

func TestProxyUserBindVerifiedTLSExactPasswordAndRetainedSearch(t *testing.T) {
	var binds, searches atomic.Int32
	server := ldaptest.Start(nil, t, "dc.example.test", func(packet *ber.Packet) []byte {
		operation := packet.Children[1].Tag
		if operation == ldap.ApplicationBindRequest {
			_, password, err := ldaptest.BindPassword(packet)
			if err != nil || string(password) != "  exact Fixture Password  " {
				t.Error("password was trimmed or normalized")
			}
			binds.Add(1)
			return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
		}
		if operation == ldap.ApplicationSearchRequest {
			searches.Add(1)
			return ldaptest.Search(packet, ldap.NewEntry("CN=user,DC=example,DC=test", map[string][]string{"cn": {"user"}}))
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	user, err := BindProxyUser(ctx, nil, Config{Server: server.URL, Trust: server.Trust, Dialer: server, Protection: "gss_seal"},
		"canonical-user", "CN=user,DC=example,DC=test", []byte("  exact Fixture Password  "))
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	for range 2 {
		result, err := user.Search(context.Background(), ldap.NewSearchRequest("CN=user,DC=example,DC=test", ldap.ScopeBaseObject,
			ldap.NeverDerefAliases, 1, 1, false, "(objectClass=*)", []string{"cn"}, nil))
		if err != nil || len(result.Entries) != 1 || user.IsMachine() || !user.Current() {
			t.Fatal("winner did not detach from attempt cancellation", result, err)
		}
	}
	if binds.Load() != 1 || searches.Load() != 2 || server.PlainOperations.Load() != 0 {
		t.Fatal("retained session repeated password or downgraded TLS")
	}
	user.Close()
	if user.Current() {
		t.Fatal("closed user session stayed eligible")
	}
}

func TestProxyUserSessionSearchPreCanceled(t *testing.T) {
	t.Run("already canceled", func(t *testing.T) {
		t.Parallel()
		cause := errors.New("caller stopped proxy search")
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(cause)
		checkPreCanceledProxySearch(ctx, t, cause)
	})
	t.Run("already expired", func(t *testing.T) {
		t.Parallel()
		cause := errors.New("proxy search ran out of time")
		ctx, cancel := context.WithDeadlineCause(t.Context(), time.Now().Add(-time.Second), cause)
		defer cancel()
		checkPreCanceledProxySearch(ctx, t, cause)
	})
}

func checkPreCanceledProxySearch(ctx context.Context, t *testing.T, cause error) {
	t.Helper()
	user, raw, searches := startProxySearchSession(t, nil)
	request := proxySessionSearchRequest()
	result, err := user.Search(ctx, request)
	checkProxySearchCanceled(t, result, err, ctx.Err(), cause)
	if !user.Current() || raw.closes.Load() != 0 || searches.Load() != 0 {
		t.Error("pre-canceled search touched the retained connection")
	}
	budget, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	result, err = user.Search(budget, request)
	if err != nil || result == nil || len(result.Entries) != 1 {
		t.Errorf("same-session search after pre-cancellation: %v, %v", result, err)
	}
}

func TestProxyUserSessionSearchInFlightCancellation(t *testing.T) {
	t.Parallel()
	submitted := make(chan struct{}, 1)
	user, raw, _ := startProxySearchSession(t, submitted)
	request := proxySessionSearchRequest()
	budget, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	ctx, cancel := context.WithCancelCause(budget)
	defer cancel(nil)
	cause := errors.New("caller stopped in-flight search")
	done := make(chan struct{})
	go func() {
		defer close(done)
		result, err := user.Search(ctx, request)
		checkProxySearchCanceled(t, result, err, context.Canceled, cause)
	}()
	select {
	case <-submitted:
	case <-budget.Done():
		t.Fatal("search not submitted")
	}
	cancel(cause)
	select {
	case <-done:
	case <-budget.Done():
		t.Fatal("search did not drain")
	}
	if user.Current() || raw.closes.Load() != 2 {
		t.Error("interrupted session was not retired before Search returned")
	}
	if result, err := user.Search(budget, request); result != nil ||
		!ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) {
		t.Errorf("retired session accepted another search: %v, %v", result, err)
	}
}

func checkProxySearchCanceled(t *testing.T, result *ldap.SearchResult, err, status, cause error) {
	t.Helper()
	if result != nil || !errors.Is(err, status) || !errors.Is(err, cause) {
		t.Errorf("search lost cancellation status or cause: result=%v, error=%v", result, err)
	}
}

const proxySessionSearchDN = "CN=user,DC=example,DC=test"

func proxySessionSearchRequest() *ldap.SearchRequest {
	return ldap.NewSearchRequest(proxySessionSearchDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, 1, false, "(objectClass=*)", []string{"cn"}, nil)
}

func startProxySearchSession(
	t *testing.T, submitted chan<- struct{},
) (*ProxyUserSession, *setupDeadlineConn, *atomic.Int32) {
	t.Helper()
	var binds, searches, dials atomic.Int32
	var server *ldaptest.Server
	t.Cleanup(func() {
		if server != nil && dials.Load() != 0 {
			checkProxySearchWireCounts(t, dials.Load(), binds.Load(), searches.Load(), server.PlainOperations.Load())
		}
	})
	server = ldaptest.Start(nil, t, "dc.example.test", func(packet *ber.Packet) []byte {
		tag := packet.Children[1].Tag
		if tag == ldap.ApplicationBindRequest {
			binds.Add(1)
			return ldaptest.Result(packet, ldap.ApplicationBindResponse, ldap.LDAPResultSuccess)
		}
		if tag != ldap.ApplicationSearchRequest {
			return nil
		}
		n := searches.Add(1)
		if submitted != nil {
			if n == 1 {
				submitted <- struct{}{}
			}
			return nil
		}
		entry := ldap.NewEntry(proxySessionSearchDN, map[string][]string{"cn": {"user"}})
		return ldaptest.Search(packet, entry)
	})
	raw := new(setupDeadlineConn)
	var cfg Config
	cfg.Server, cfg.Trust = server.URL, server.Trust
	cfg.Dialer = dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		conn, err := server.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		raw.Conn = conn
		return raw, nil
	})
	budget, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	user, err := BindProxyUser(budget, nil, cfg, "canonical-user", proxySessionSearchDN, []byte("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		user.Close()
		// One raw interrupt and one TLS-owned close, even after explicit Close.
		if got := raw.closes.Load(); got != 2 {
			t.Errorf("underlying close calls = %d, want 2", got)
		}
	})
	return user, raw, &searches
}

func checkProxySearchWireCounts(t *testing.T, dials, binds, searches, plaintext int32) {
	t.Helper()
	if dials != 1 || binds != 1 || searches != 1 || plaintext != 0 {
		t.Errorf("dials=%d binds=%d searches=%d plaintext=%d", dials, binds, searches, plaintext)
	}
}

func TestProxyUserBindProtectionAndMalformedRepliesAreOperational(t *testing.T) {
	for _, test := range []string{"trust", "malformed", "referral", "busy", "rejection"} {
		t.Run(test, func(t *testing.T) {
			var binds atomic.Int32
			server := ldaptest.Start(nil, t, "dc.example.test", func(packet *ber.Packet) []byte {
				binds.Add(1)
				switch test {
				case "malformed":
					return []byte{0x30, 5, 2, 1, 1, 0x61, 0}
				case "referral":
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 10)
				case "busy":
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 51)
				case "rejection":
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 49)
				}
				return nil
			})
			trust := server.Trust
			if test == "trust" {
				var err error
				trust, err = ldaptransport.NewTrustFromPEM(nil, ldaptransport.Policy{}, testcert.NewAuthority(t, nil).PEM())
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			user, err := BindProxyUser(ctx, nil, Config{Server: server.URL, Trust: trust, Dialer: server}, "identity", "CN=user", []byte("synthetic"))
			if user != nil || err == nil {
				t.Fatal("failed security/protocol Bind succeeded", user, err)
			}
			if ldap.IsErrorWithCode(err, 49) != (test == "rejection") {
				t.Fatal("operational failure became credential rejection", err)
			}
			if test == "trust" && (!errors.Is(err, ldaptransport.ErrProtection) || binds.Load() != 0) {
				t.Fatal("credentials escaped before trust verification", err, binds.Load())
			}
			if test != "trust" && binds.Load() != 1 {
				t.Fatal("failed Bind retried its password", binds.Load())
			}
		})
	}
}

func TestProxyUserBindRejectionPreservesCloseError(t *testing.T) {
	t.Parallel()
	peer := startProxyBindRejectionPeer(t)
	closeErr := errors.New("injected rejected bind close error")
	raw := new(setupDeadlineConn)
	raw.closeErr = closeErr
	var dials int
	var cfg Config
	cfg.Server, cfg.Trust = peer.URL, peer.Trust
	cfg.Dialer = dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		dials++
		conn, err := peer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		raw.Conn = conn
		return raw, nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	session, err := BindProxyUser(ctx, nil, cfg, "identity", "CN=user", []byte("synthetic"))
	if session != nil {
		t.Cleanup(session.Close)
		t.Error("rejected bind published a session")
	}
	if !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) || !errors.Is(err, closeErr) {
		t.Errorf("bind lost rejection or cleanup error: %v", err)
	}
	if dials != 1 || raw.closes.Load() != 1 {
		t.Errorf("bind dials=%d, closes=%d; want one each", dials, raw.closes.Load())
	}
}

func startProxyBindRejectionPeer(t *testing.T) *ldaptest.Server {
	t.Helper()
	var binds atomic.Int32
	var peer *ldaptest.Server
	t.Cleanup(func() {
		if peer != nil && (binds.Load() != 1 || peer.PlainOperations.Load() != 0) {
			t.Errorf("protected binds=%d, plaintext operations=%d", binds.Load(), peer.PlainOperations.Load())
		}
	})
	peer = ldaptest.Start(nil, t, "dc.example.test", func(packet *ber.Packet) []byte {
		if packet.Children[1].Tag != ldap.ApplicationBindRequest {
			t.Error("unexpected LDAP operation")
			return nil
		}
		binds.Add(1)
		return ldaptest.Result(packet, ldap.ApplicationBindResponse, ldap.LDAPResultInvalidCredentials)
	})
	return peer
}

func TestProxyUserBindCancellationClosesHungConnection(t *testing.T) {
	submitted := make(chan struct{}, 1)
	var binds, dials atomic.Int32
	server := ldaptest.Start(nil, t, "dc.example.test", func(*ber.Packet) []byte {
		if binds.Add(1) == 1 {
			submitted <- struct{}{}
		}
		return nil
	})
	raw := new(setupDeadlineConn)
	var cfg Config
	cfg.Server, cfg.Trust = server.URL, server.Trust
	cfg.Dialer = dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		conn, err := server.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		raw.Conn = conn
		return raw, nil
	})
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	cause := errors.New("proxy bind caller canceled")
	result := make(chan error, 1)
	go func() {
		session, err := BindProxyUser(ctx, nil, cfg, "identity", "CN=user", []byte("synthetic"))
		if session != nil {
			session.Close()
			t.Error("canceled bind published a session")
		}
		result <- err
	}()
	select {
	case <-submitted:
	case <-time.After(time.Second):
		t.Fatal("password not submitted")
	}
	cancel(cause)
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) || !errors.Is(err, cause) {
			t.Errorf("bind lost cancellation status or cause: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("hung Bind ignored cancellation")
	}
	// One raw interrupt and one TLS-owned close; no second interrupt after draining.
	if got := raw.closes.Load(); got != 2 {
		t.Errorf("underlying close calls = %d, want 2", got)
	}
	if dials.Load() != 1 || binds.Load() != 1 || server.PlainOperations.Load() != 0 {
		t.Errorf("dials=%d binds=%d plaintext=%d", dials.Load(), binds.Load(), server.PlainOperations.Load())
	}
}

func TestProxyUserBindCanceledBeforeDial(t *testing.T) {
	t.Parallel()
	cause := errors.New("caller deadline cause")
	ctx, cancel := context.WithDeadlineCause(t.Context(), time.Now().Add(-time.Second), cause)
	defer cancel()
	err := failedProxyBindDial(ctx, t, 0, func(context.Context, string, string) (net.Conn, error) {
		t.Error("expired proxy bind reached the dialer")
		return nil, context.DeadlineExceeded
	})
	checkProxyBindCancellation(t, err, context.DeadlineExceeded, cause)
}

func TestProxyUserBindCanceledDuringDial(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	cause := errors.New("caller withdrew during dial")
	err := failedProxyBindDial(ctx, t, 1, func(ctx context.Context, _, _ string) (net.Conn, error) {
		cancel(cause)
		return nil, ctx.Err()
	})
	checkProxyBindCancellation(t, err, context.Canceled, cause)
}

func TestProxyUserBindCanceledDuringStartTLS(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	cause := errors.New("caller withdrew during StartTLS")
	left, right := net.Pipe()
	t.Cleanup(func() {
		if err := errors.Join(left.Close(), right.Close()); err != nil {
			t.Error(err)
		}
	})
	raw := new(proxyStartTLSCancelConn)
	raw.Conn = left
	raw.closeErr = errors.New("injected transport close failure")
	raw.cancel = func() { cancel(cause) }
	err := failedProxyBindDial(ctx, t, 1, func(context.Context, string, string) (net.Conn, error) {
		return raw, nil
	})
	checkProxyBindCancellation(t, err, context.Canceled, cause)
	if !errors.Is(err, raw.closeErr) || raw.writes.Load() != 1 || raw.closes.Load() == 0 {
		t.Errorf("StartTLS writes=%d closes=%d error=%v", raw.writes.Load(), raw.closes.Load(), err)
	}
}

type proxyStartTLSCancelConn struct {
	setupDeadlineConn
	cancel func()
	writes atomic.Int32
}

func (c *proxyStartTLSCancelConn) Write([]byte) (int, error) {
	c.writes.Add(1)
	c.cancel()
	return 0, context.Canceled
}

func TestProxyUserBindPreservesIndependentDialError(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cause := errors.New("independent dial failure")
	err := failedProxyBindDial(ctx, t, 1, func(context.Context, string, string) (net.Conn, error) {
		cancel()
		return nil, cause
	})
	if !errors.Is(err, cause) || errors.Is(err, context.Canceled) {
		t.Errorf("independent dial failure was classified as cancellation: %v", err)
	}
}

func checkProxyBindCancellation(t *testing.T, err, status, cause error) {
	t.Helper()
	if !errors.Is(err, status) || !errors.Is(err, cause) {
		t.Errorf("dial lost cancellation status or cause: %v", err)
	}
}

func failedProxyBindDial(ctx context.Context, t *testing.T, wantDials int, dial dialFunc) error {
	t.Helper()
	const host = "proxy-dial.example.test"
	peer := startAuthDeadlinePeer(t, host, 0)
	var cfg Config
	cfg.Server, cfg.Trust = peer.URL, peer.Trust
	var dials int
	cfg.Dialer = dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		dials++
		return dial(ctx, network, address)
	})
	session, err := BindProxyUser(ctx, nil, cfg, "identity", "CN=user", []byte("synthetic"))
	if session != nil {
		t.Cleanup(session.Close)
		t.Error("failed dial published a proxy session")
	}
	if dials != wantDials {
		t.Errorf("proxy bind attempted %d dials, want %d", dials, wantDials)
	}
	return err
}

func TestProxyUserBindDeadlineCleanup(t *testing.T) {
	for _, tt := range []struct {
		name      string
		failAt    int
		wantBinds int32
	}{
		{name: "install", failAt: 3, wantBinds: 0},
		{name: "clear", failAt: 4, wantBinds: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			peer := startAuthDeadlinePeer(t, "proxy-deadline.example.test", tt.wantBinds)
			raw := new(setupDeadlineConn)
			raw.failAt = tt.failAt
			raw.failure = errors.New("injected proxy deadline failure")
			raw.closeErr = errors.New("injected proxy close failure")
			var dials int
			dialer := dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
				dials++
				conn, err := peer.DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				raw.Conn = conn
				return raw, nil
			})
			deadline := time.Now().Add(4 * time.Second)
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			var cfg Config
			cfg.Server, cfg.Trust, cfg.Dialer = peer.URL, peer.Trust, dialer
			session, err := BindProxyUser(ctx, nil, cfg, "identity", "CN=user", []byte("synthetic"))
			if session != nil {
				t.Cleanup(session.Close)
				t.Error("failed deadline setup published a proxy session")
			}
			assertProxyDeadlineCleanup(t, raw, err, dials, deadline)
		})
	}
}

func assertProxyDeadlineCleanup(t *testing.T, raw *setupDeadlineConn, err error, dials int, deadline time.Time) {
	t.Helper()
	if !errors.Is(err, raw.failure) || !errors.Is(err, raw.closeErr) {
		t.Errorf("proxy bind did not preserve deadline and close failures: %v", err)
	}
	if dials != 1 || raw.closes.Load() != 1 {
		t.Errorf("proxy bind dials=%d closes=%d, want one each", dials, raw.closes.Load())
	}
	if len(raw.cleared) != raw.failAt || !raw.setupDeadline.Equal(deadline) {
		t.Errorf("proxy bind deadline changes=%v installed=%v want=%v", raw.cleared, raw.setupDeadline, deadline)
	}
}

func TestProxyUserBindCanceledDuringHandoff(t *testing.T) {
	t.Run("clear succeeds", func(t *testing.T) {
		t.Parallel()
		testCanceledProxyDeadline(t, 4, 1, nil)
	})
	t.Run("clear fails", func(t *testing.T) {
		t.Parallel()
		testCanceledProxyDeadline(t, 4, 1, errors.New("injected handoff deadline error"))
	})
}

func TestProxyUserBindCanceledDuringDeadlineInstall(t *testing.T) {
	t.Run("install succeeds", func(t *testing.T) {
		t.Parallel()
		testCanceledProxyDeadline(t, 3, 0, nil)
	})
	t.Run("install fails", func(t *testing.T) {
		t.Parallel()
		testCanceledProxyDeadline(t, 3, 0, errors.New("injected bind deadline error"))
	})
}

func testCanceledProxyDeadline(t *testing.T, cancelAt int, wantBinds int32, deadlineErr error) {
	t.Helper()
	peer := startAuthDeadlinePeer(t, "proxy-cancel.example.test", wantBinds)
	deadlineCtx, stopDeadline := context.WithTimeout(t.Context(), 4*time.Second)
	defer stopDeadline()
	ctx, cancel := context.WithCancelCause(deadlineCtx)
	defer cancel(nil)
	cause := errors.New("proxy bind caller withdrew")
	raw := new(proxyDeadlineCancelConn)
	raw.cancelAt = cancelAt
	raw.cancel = func() { cancel(cause) }
	raw.closeErr = errors.New("injected proxy close error")
	if deadlineErr != nil {
		raw.failAt, raw.failure = cancelAt, deadlineErr
	}
	var dials int
	var cfg Config
	cfg.Server, cfg.Trust = peer.URL, peer.Trust
	cfg.Dialer = dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		dials++
		conn, err := peer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		raw.Conn = conn
		return raw, nil
	})
	session, err := BindProxyUser(ctx, nil, cfg, "identity", "CN=user", []byte("synthetic"))
	if session != nil {
		t.Cleanup(session.Close)
		t.Error("canceled bind published a session")
	}
	assertCanceledProxyDeadline(t, raw, err, cause, dials)
}

func assertCanceledProxyDeadline(t *testing.T, raw *proxyDeadlineCancelConn, err, cause error, dials int) {
	t.Helper()
	if !errors.Is(err, context.Canceled) || !errors.Is(err, cause) || !errors.Is(err, raw.closeErr) {
		t.Errorf("proxy bind lost cancellation or cleanup cause: %v", err)
	}
	if raw.failure != nil && !errors.Is(err, raw.failure) {
		t.Errorf("proxy bind lost deadline cause: %v", err)
	}
	if dials != 1 || raw.closes.Load() != 1 {
		t.Errorf("proxy bind dials=%d closes=%d, want one each", dials, raw.closes.Load())
	}
}

type proxyDeadlineCancelConn struct {
	setupDeadlineConn
	cancelAt int
	cancel   func()
}

func (c *proxyDeadlineCancelConn) SetDeadline(deadline time.Time) error {
	err := c.setupDeadlineConn.SetDeadline(deadline)
	if len(c.cleared) == c.cancelAt {
		c.cancel()
	}
	return err
}
