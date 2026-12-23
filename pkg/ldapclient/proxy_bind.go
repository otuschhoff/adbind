package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

const proxyBindTimeout = 30 * time.Second

// ProxyUserSession owns a dedicated LDAP connection bound as the proxy user.
// It is not shared with machine reads and must be closed when no longer used.
type ProxyUserSession struct {
	logger *logging.Logger

	connection *authBindConn
	host       string
	identity   string
	closed     atomic.Bool
	once       sync.Once
}

// BindProxyUser opens a separate verified TLS connection to this client's
// controller and binds as dn. It returns LDAP Unavailable if the protected
// machine connection is not ready for proxy reads.
func (c *ADClient) BindProxyUser(ctx context.Context, identity, dn string, password []byte) (*ProxyUserSession, error) {
	if c == nil || !c.ProxyReadReady() {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("protected machine generation unavailable")}
	}
	return BindProxyUser(ctx, c.logger, Config{Server: c.serverURL, Trust: c.trust, Dialer: c.dialer, LoopGuard: c.loopGuard}, identity, dn, password)
}

// DC returns the host of the controller used for the user bind.
func (s *ProxyUserSession) DC() string {
	if s == nil {
		return ""
	}
	return s.host
}

// Identity returns the caller-supplied identity associated with the session,
// which need not be the DN sent in the bind.
func (s *ProxyUserSession) Identity() string {
	if s == nil {
		return ""
	}
	return s.identity
}

// IsMachine reports false because the session is bound as a user.
func (s *ProxyUserSession) IsMachine() bool { return false }

// Current reports whether the session and its connection are not closing.
// It does not probe the server.
func (s *ProxyUserSession) Current() bool {
	if s == nil || s.connection == nil || s.connection.Conn == nil {
		return false
	}
	return !s.closed.Load() && !s.connection.IsClosing()
}

// Close retires the session and closes its connection once.
func (s *ProxyUserSession) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		s.closed.Store(true)
		if s.connection != nil {
			if err := s.connection.Close(); err != nil && s.logger != nil {
				// The session is already retired; preserve the idempotent API while
				// keeping close failures visible to the bounded logger.
				s.logger.Warnf("Failed to close proxy user LDAP session")
			}
		}
	})
}

// Search runs a bounded read on the authenticated socket. An already-done
// context leaves the session untouched; interruption of an admitted search
// retires the session.
func (s *ProxyUserSession) Search(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if ctx == nil {
		return nil, errors.New("proxy user search requires context")
	}
	if err := ctx.Err(); err != nil {
		return nil, withCancellationCause(ctx, err)
	}
	if !s.Current() {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("authenticated user session is closed")}
	}
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(closed)
		s.Close()
	})
	result, err := ldaputil.SearchBounded(ctx, s.connection.Conn, request, ldaptransport.ProxyFrameLimit)
	if !stop() {
		<-closed
		return nil, withCancellationCause(ctx, ctx.Err())
	}
	if status := ctx.Err(); status != nil && errors.Is(err, status) {
		// The read saw cancellation before the callback could take ownership.
		s.Close()
		return nil, withCancellationCause(ctx, status)
	}
	if err != nil {
		return result, fmt.Errorf("search authenticated proxy session: %w", err)
	}
	return result, nil
}

// BindProxyUser never touches a pooled machine connection, retries a password,
// follows a referral, or retains credentials in the returned session.
func BindProxyUser(ctx context.Context, appLogger *logging.Logger, cfg Config, identity, dn string, password []byte) (*ProxyUserSession, error) {
	if ctx == nil {
		return nil, errors.New("LDAP proxy bind requires context")
	}
	if identity == "" || dn == "" || len(password) == 0 {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultInvalidCredentials, Err: errors.New("nonempty identity and password required")}
	}
	endpoint, err := ldaptransport.Endpoint(cfg.Server)
	if err != nil {
		return nil, fmt.Errorf("resolve LDAP proxy bind endpoint: %w", err)
	}
	trust, err := proxyBindTrust(appLogger, cfg)
	if err != nil {
		return nil, err
	}
	tlsConfig, err := trust.TLSConfig(endpoint.Hostname())
	if err != nil {
		return nil, fmt.Errorf("configure LDAP proxy bind TLS: %w", err)
	}
	conn, raw, err := (ldaptransport.Transport{LoopGuard: cfg.LoopGuard}).DialProxy(ctx, cfg.Server, tlsConfig, cfg.Dialer, nil)
	if err != nil {
		if status := ctx.Err(); status != nil && errors.Is(err, status) {
			return nil, withCancellationCause(ctx, err)
		}
		return nil, fmt.Errorf("open LDAP proxy bind connection: %w", err)
	}
	session := &ProxyUserSession{logger: appLogger, connection: &authBindConn{Conn: conn, raw: raw}, host: endpoint.Hostname(), identity: identity}
	conn.SetTimeout(proxyBindTimeout)
	if err := executeProxyUserBind(ctx, session, dn, password); err != nil {
		return nil, err
	}
	return session, nil
}

func executeProxyUserBind(ctx context.Context, session *ProxyUserSession, dn string, password []byte) error {
	conn, raw := session.connection.Conn, session.connection.raw
	if deadlineErr := installProxyBindDeadline(ctx, raw); deadlineErr != nil {
		return closeFailedLDAPSetup(conn, deadlineErr)
	}
	stop := netutil.CloseOnCancel(ctx, session.connection)
	err := conn.Bind(dn, string(password))
	stopped := stop()
	if ctxErr := ctx.Err(); ctxErr != nil {
		cancelErr := withCancellationCause(ctx, ctxErr)
		if stopped {
			return closeFailedLDAPSetup(conn, cancelErr)
		}
		return cancelErr
	}
	if err != nil {
		return closeFailedLDAPSetup(conn, err)
	}
	if err := finishProxyBindHandoff(ctx, raw); err != nil {
		return closeFailedLDAPSetup(conn, err)
	}
	return nil
}

func proxyBindTrust(appLogger *logging.Logger, cfg Config) (*ldaptransport.Trust, error) {
	if cfg.Trust != nil {
		return cfg.Trust, nil
	}
	trust, err := ldaptransport.NewTrust(appLogger, ldaptransport.Policy{Protection: "tls", CAFile: cfg.TLSCAFile, Revocation: cfg.TLSRevocation})
	if err != nil {
		return nil, fmt.Errorf("prepare LDAP proxy bind trust: %w", err)
	}
	return trust, nil
}

func installProxyBindDeadline(ctx context.Context, socket interface{ SetDeadline(time.Time) error }) error {
	var setupErr error
	if deadline, ok := ctx.Deadline(); ok {
		if err := socket.SetDeadline(deadline); err != nil {
			setupErr = fmt.Errorf("set LDAP proxy bind deadline: %w", err)
		}
	}
	return proxyBindDeadlineError(ctx, setupErr)
}

func finishProxyBindHandoff(ctx context.Context, socket interface{ SetDeadline(time.Time) error }) error {
	err := socket.SetDeadline(time.Time{})
	if err != nil {
		err = fmt.Errorf("clear LDAP proxy bind deadline: %w", err)
	}
	return proxyBindDeadlineError(ctx, err)
}

func proxyBindDeadlineError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		canceled := withCancellationCause(ctx, ctxErr)
		if err != nil {
			return errors.Join(canceled, err)
		}
		return canceled
	}
	return err
}
