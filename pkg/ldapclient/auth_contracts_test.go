package ldapclient

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/ldap/v3"
)

func TestAuthenticationPublicContracts(t *testing.T) {
	contractHostTrust(t)
	for _, scenario := range []string{"success", "credentials", "busy", "missing", "ambiguous", "trust", "cancel-bind", "cancel-search", "pre-cancel"} {
		t.Run(scenario, func(t *testing.T) {
			var passwords, searches atomic.Int32
			entered := make(chan struct{}, 1)
			server := ldaptest.Start(nil, t, "127.0.0.1", func(packet *ber.Packet) []byte {
				if packet.Children[1].Tag == ldap.ApplicationBindRequest {
					dn, password, err := ldaptest.BindPassword(packet)
					if err != nil {
						t.Error(err)
					}
					if len(password) == 0 {
						return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
					}
					passwords.Add(1)
					if dn != "CN=alice,"+contractBaseDN || string(password) != "  exact Password  " {
						t.Error("authentication changed DN or password")
					}
					switch scenario {
					case "credentials":
						return ldaptest.Result(packet, ldap.ApplicationBindResponse, ldap.LDAPResultInvalidCredentials)
					case "busy":
						return ldaptest.Result(packet, ldap.ApplicationBindResponse, ldap.LDAPResultBusy)
					case "cancel-bind":
						entered <- struct{}{}
						return nil
					}
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
				}
				searches.Add(1)
				entry := ldap.NewEntry("CN=alice,"+contractBaseDN, nil)
				switch scenario {
				case "missing":
					return ldaptest.Search(packet)
				case "ambiguous":
					return ldaptest.Search(packet, entry, entry)
				case "cancel-search":
					entered <- struct{}{}
					return nil
				}
				return ldaptest.Search(packet, entry)
			})
			client, err := NewADClientContext(t.Context(), nil, Config{
				Server: server.URL, Trust: server.Trust, Dialer: server, BaseDN: contractBaseDN,
				Isolated: true, AllowAnonymousRootBind: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			var closeErr error
			if scenario == "credentials" || scenario == "success" {
				closeErr = net.ErrClosed
			}
			dials, closes := countAuthenticationBindSockets(client, server, closeErr)
			if scenario == "trust" {
				trust, trustErr := ldaptransport.NewTrustFromPEM(nil, ldaptransport.Policy{}, testcert.NewAuthority(t, nil).PEM())
				if trustErr != nil {
					t.Fatal(trustErr)
				}
				client.tlsConfig, err = trust.TLSConfig("127.0.0.1")
				if err != nil {
					t.Fatal(err)
				}
			}

			ctx, cancel := context.WithCancelCause(t.Context())
			t.Cleanup(func() { cancel(nil) })
			stopCause := errors.New("authentication request withdrawn")
			if scenario == "pre-cancel" {
				cancel(nil)
			}
			done := make(chan error, 1)
			go func() { done <- client.AuthenticateUserContext(ctx, "alice", "  exact Password  ") }()
			if scenario == "cancel-bind" || scenario == "cancel-search" {
				select {
				case <-entered:
				case <-time.After(time.Second):
					t.Fatal("authentication did not reach cancellation boundary")
				}
				cancel(stopCause)
			}
			select {
			case err = <-done:
			case <-time.After(time.Second):
				t.Fatal("authentication did not drain")
			}
			switch scenario {
			case "success":
				if err != nil {
					t.Fatal(err)
				}
			case "credentials":
				if !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) || errors.Is(err, closeErr) {
					t.Fatalf("cleanup changed credential rejection: %v", err)
				}
			case "busy":
				if !ldap.IsErrorWithCode(err, ldap.LDAPResultBusy) || ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
					t.Fatalf("operational failure became credentials failure: %v", err)
				}
			case "cancel-bind", "cancel-search", "pre-cancel":
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("authentication lost cancellation: %v", err)
				}
				if scenario != "pre-cancel" && !errors.Is(err, stopCause) {
					t.Errorf("authentication lost the caller's cancellation cause: %v", err)
				}
				if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
					t.Errorf("cancellation became a credential rejection: %v", err)
				}
			default:
				if err == nil || ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
					t.Fatalf("lookup/protection failure became credential rejection: %v", err)
				}
			}
			wantPasswords := int32(0)
			if scenario == "success" || scenario == "credentials" || scenario == "busy" || scenario == "cancel-bind" {
				wantPasswords = 1
			}
			if passwords.Load() != wantPasswords || server.PlainOperations.Load() != 0 || client.conn.IsClosing() {
				t.Fatalf("password replay/downgrade/shared close: passwords=%d want=%d plain=%d", passwords.Load(), wantPasswords, server.PlainOperations.Load())
			}
			if scenario == "pre-cancel" && searches.Load() != 0 {
				t.Fatal("cancelled authentication searched")
			}
			if wantPasswords == 1 {
				if got := dials.Load(); got != 1 {
					t.Errorf("dedicated bind dialed %d times, want one dial", got)
				}
				wantCloses := int32(1)
				if scenario == "cancel-bind" {
					wantCloses = 2 // Raw interrupt followed by TLS close.
				}
				if got := closes.Load(); got != wantCloses {
					t.Errorf("dedicated bind closed the raw socket %d times, want %d", got, wantCloses)
				}
			}
		})
	}
}

func countAuthenticationBindSockets(
	client *ADClient,
	server *ldaptest.Server,
	closeErr error,
) (*atomic.Int32, *atomic.Int32) {
	dials, closes := new(atomic.Int32), new(atomic.Int32)
	client.dialer = dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		conn, err := server.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &authContractSocket{Conn: conn, closes: closes, closeErr: closeErr}, nil
	})
	return dials, closes
}

type authContractSocket struct {
	net.Conn
	closes   *atomic.Int32
	closeErr error
}

func (c *authContractSocket) Close() error {
	c.closes.Add(1)
	return errors.Join(c.Conn.Close(), c.closeErr)
}

func TestAuthenticationRetainsDialerAndCancellationCause(t *testing.T) {
	contractHostTrust(t)
	for _, cancelled := range []bool{false, true} {
		client := contractReadClient(t, func(packet *ber.Packet) []byte { return contractReadResponse(t, packet) })
		cause := errors.New("auth transport failure")
		entered := make(chan struct{})
		client.dialer = dialFunc(func(ctx context.Context, _, address string) (net.Conn, error) {
			if address != strings.TrimPrefix(client.serverURL, "ldap://") {
				t.Errorf("authentication changed its endpoint: %s", address)
			}
			close(entered)
			if cancelled {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, cause
		})
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		done := make(chan error, 1)
		go func() { done <- client.AuthenticateUserContext(ctx, "alice", "synthetic password") }()
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("owned authentication bypassed its configured dialer")
		}
		want := cause
		if cancelled {
			cancel(cause)
			want = context.Canceled
		}
		select {
		case err := <-done:
			if !errors.Is(err, want) || client.conn.IsClosing() {
				t.Fatalf("authentication cause/ownership lost: %v", err)
			}
			if !errors.Is(err, cause) {
				t.Errorf("authentication lost the caller's cancellation cause: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("authentication dial did not drain")
		}
		cancel(nil)
	}
}

func TestAuthenticationPreservesIndependentDialError(t *testing.T) {
	contractHostTrust(t)
	client := contractReadClient(t, func(packet *ber.Packet) []byte { return contractReadResponse(t, packet) })
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	cause := errors.New("authentication request withdrawn")
	dialErr := errors.New("independent authentication dial error")
	var dials int
	client.dialer = dialFunc(func(context.Context, string, string) (net.Conn, error) {
		dials++
		cancel(cause)
		return nil, dialErr
	})

	err := client.AuthenticateUserContext(ctx, "alice", "synthetic password")
	if !errors.Is(err, dialErr) || errors.Is(err, context.Canceled) || errors.Is(err, cause) {
		t.Errorf("authentication replaced an independent dial error with cancellation: %v", err)
	}
	if dials != 1 || client.conn.IsClosing() {
		t.Errorf("authentication dials=%d, shared closing=%t", dials, client.conn.IsClosing())
	}
}

func TestAuthenticationCanceledDuringDeadlineSetup(t *testing.T) {
	contractHostTrust(t)
	t.Run("deadline installed", func(t *testing.T) {
		checkAuthenticationCanceledDuringDeadlineSetup(t, nil)
	})
	t.Run("deadline rejected", func(t *testing.T) {
		checkAuthenticationCanceledDuringDeadlineSetup(t, context.Canceled)
	})
}

func checkAuthenticationCanceledDuringDeadlineSetup(t *testing.T, deadlineErr error) {
	t.Helper()
	client := contractReadClient(t, func(packet *ber.Packet) []byte { return contractReadResponse(t, packet) })
	peer := startAuthDeadlinePeer(t, "127.0.0.1", 0)
	trust, err := peer.Trust.TLSConfig("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	client.serverURL, client.tlsConfig = peer.URL, trust
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	cause := errors.New("authentication request withdrawn during deadline setup")
	raw := new(proxyDeadlineCancelConn)
	raw.cancelAt = 3 // After StartTLS deadline install and clear.
	raw.cancel = func() { cancel(cause) }
	if deadlineErr != nil {
		raw.failAt, raw.failure = raw.cancelAt, deadlineErr
	}
	raw.closeErr = errors.New("injected authentication setup close error")
	var dials int
	client.dialer = dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		dials++
		conn, dialErr := peer.DialContext(ctx, network, address)
		if dialErr != nil {
			return nil, dialErr
		}
		raw.Conn = conn
		return raw, nil
	})

	err = client.AuthenticateUserContext(ctx, "alice", "synthetic password")
	if !errors.Is(err, context.Canceled) || !errors.Is(err, cause) || !errors.Is(err, raw.closeErr) {
		t.Errorf("authentication lost cancellation or setup cleanup cause: %v", err)
	}
	if dials != 1 || raw.closes.Load() != 1 || client.conn.IsClosing() {
		t.Errorf("authentication dials=%d, closes=%d, shared closing=%t", dials, raw.closes.Load(), client.conn.IsClosing())
	}
}

func TestAuthenticationRetainsExpiredDeadlineCause(t *testing.T) {
	contractHostTrust(t)
	var searches atomic.Int32
	client := contractReadClient(t, func(packet *ber.Packet) []byte {
		searches.Add(1)
		return contractReadResponse(t, packet)
	})
	client.dialer = dialFunc(func(context.Context, string, string) (net.Conn, error) {
		t.Error("authentication dialed with an expired deadline")
		return nil, errors.New("unexpected authentication dial")
	})
	cause := errors.New("authentication budget expired")
	ctx, cancel := context.WithDeadlineCause(t.Context(), time.Now().Add(-time.Second), cause)
	defer cancel()
	err := client.AuthenticateUserContext(ctx, "alice", "synthetic password")
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, cause) {
		t.Fatalf("authentication lost deadline status or cause: %v", err)
	}
	if searches.Load() != 0 || client.conn.IsClosing() {
		t.Fatal("expired authentication searched or closed the shared connection")
	}
}
