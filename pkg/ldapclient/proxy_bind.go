package ldapclient

import (
	"context"
	"errors"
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
			stop()
			session.Close()
			return nil, err
		}
	}
	err = conn.Bind(dn, string(password))
	if !stop() || ctx.Err() != nil {
		err = ctx.Err()
		if err == nil {
			err = context.Canceled
		}
	}
	if err == nil {
		err = raw.SetDeadline(time.Time{})
	}
	if err != nil {
		session.Close()
		return nil, err
	}
	return session, nil
}
