package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

type ProxyUserSession struct {
	connection *authBindConn
	host       string
	identity   string
	closed     atomic.Bool
	once       sync.Once
}

func (c *ADClient) BindProxyUser(ctx context.Context, identity, dn string, password []byte) (*ProxyUserSession, error) {
	if !c.ProxyReadReady() {
		return nil, ldap.NewError(ldap.LDAPResultUnavailable, errors.New("protected machine generation unavailable"))
	}
	return BindProxyUser(ctx, Config{Server: c.serverURL, Trust: c.trust, Dialer: c.dialer}, identity, dn, password)
}

func (s *ProxyUserSession) DC() string       { return s.host }
func (s *ProxyUserSession) Identity() string { return s.identity }
func (s *ProxyUserSession) IsMachine() bool  { return false }
func (s *ProxyUserSession) Current() bool {
	return !s.closed.Load() && !s.connection.IsClosing()
}
func (s *ProxyUserSession) Close() {
	s.once.Do(func() {
		s.closed.Store(true)
		s.connection.Close()
	})
}

func (s *ProxyUserSession) Search(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if !s.Current() {
		return nil, ldap.NewError(ldap.LDAPResultUnavailable, errors.New("authenticated user session is closed"))
	}
	stop := netutil.CloseOnCancel(ctx, s.connection)
	defer stop()
	return ldaputil.SearchBounded(ctx, s.connection.Conn, request, ldaptransport.ProxyFrameLimit)
}

// BindProxyUser never touches a pooled machine connection, retries a password,
// follows a referral, or retains credentials in the returned session.
func BindProxyUser(ctx context.Context, cfg Config, identity, dn string, password []byte) (*ProxyUserSession, error) {
	if identity == "" || dn == "" || len(password) == 0 {
		return nil, ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("nonempty identity and password required"))
	}
	endpoint, err := ldaptransport.Endpoint(cfg.Server)
	if err != nil {
		return nil, err
	}
	trust := cfg.Trust
	if trust == nil {
		trust, err = ldaptransport.NewTrust(ldaptransport.Policy{Protection: "tls", CAFile: cfg.TLSCAFile, Revocation: cfg.TLSRevocation})
		if err != nil {
			return nil, err
		}
	}
	tlsConfig, err := trust.TLSConfig(endpoint.Hostname())
	if err != nil {
		return nil, err
	}
	conn, raw, err := ldaptransport.DialProxy(ctx, cfg.Server, tlsConfig, cfg.Dialer, nil)
	if err != nil {
		return nil, err
	}
	session := &ProxyUserSession{connection: &authBindConn{Conn: conn, raw: raw}, host: endpoint.Hostname(), identity: identity}
	stop := netutil.CloseOnCancel(ctx, session.connection)
	conn.SetTimeout(30 * time.Second)
	if deadline, ok := ctx.Deadline(); ok {
		if err := raw.SetDeadline(deadline); err != nil {
			setupErr := fmt.Errorf("set LDAP proxy bind deadline: %w", err)
			if stop() {
				return nil, closeFailedLDAPSetup(conn, setupErr)
			}
			// Cancellation already closed the connection and stop joined it.
			return nil, setupErr
		}
	}
	err = conn.Bind(dn, string(password))
	stopped := stop()
	if ctxErr := ctx.Err(); ctxErr != nil {
		cancelErr := withAuthCancellationCause(ctx, ctxErr)
		if stopped {
			return nil, closeFailedLDAPSetup(conn, cancelErr)
		}
		return nil, cancelErr
	}
	if err != nil {
		session.Close()
		return nil, err
	}
	if err := finishProxyBindHandoff(ctx, raw); err != nil {
		return nil, closeFailedLDAPSetup(conn, err)
	}
	return session, nil
}

func finishProxyBindHandoff(ctx context.Context, socket interface{ SetDeadline(time.Time) error }) error {
	err := socket.SetDeadline(time.Time{})
	if err != nil {
		err = fmt.Errorf("clear LDAP proxy bind deadline: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		canceled := withAuthCancellationCause(ctx, ctxErr)
		if err != nil {
			return errors.Join(canceled, err)
		}
		return canceled
	}
	return err
}
