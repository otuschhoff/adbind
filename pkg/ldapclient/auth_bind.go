package ldapclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

// AuthenticateUser performs PAM-style authentication against Active Directory.
// It binds to LDAP using the user's credentials to verify the password.
func (c *ADClient) AuthenticateUser(username, password string) error {
	if c == nil {
		return errors.New("authentication requires an AD client")
	}
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return c.AuthenticateUserContext(ctx, username, password)
}

// AuthenticateUserContext verifies a password over a separate, verified TLS connection.
// Cancellation errors match both the context status and any caller-supplied cause.
// An independent setup failure is not replaced by concurrent cancellation.
func (c *ADClient) AuthenticateUserContext(ctx context.Context, username, password string) error {
	if c == nil {
		return errors.New("authentication requires an initialized AD client")
	}
	if ctx == nil {
		return errors.New("authentication requires context")
	}
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	if strings.TrimSpace(password) == "" {
		return errors.New("authentication failed: empty password")
	}
	if c.queryExecutor == nil {
		return errors.New("authentication requires an initialized AD client")
	}
	dn, err := c.WithContext(ctx).queryExecutor.UserDNByName(username)
	if err != nil {
		return fmt.Errorf("look up authentication account: %w", wrapIfCanceled(ctx, err))
	}
	conn, err := c.openAuthBindConnContext(ctx)
	if err != nil {
		return fmt.Errorf("authentication failed: %w", wrapIfCanceled(ctx, err))
	}
	return c.bindDedicatedAuthConn(ctx, conn, dn, password)
}

func wrapIfCanceled(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
		return withCancellationCause(ctx, err)
	}
	return err
}

func (c *ADClient) bindDedicatedAuthConn(ctx context.Context, conn *authBindConn, dn, password string) error {
	stop := netutil.CloseOnCancel(ctx, conn)
	defer func() {
		// If cancellation started cleanup, stop waits for it to finish.
		if !stop() {
			return
		}
		if closeErr := conn.Conn.Close(); closeErr != nil && c.logger != nil {
			// A teardown error must not change the bind verdict or DC health feedback.
			c.logger.Warnf("Failed to close dedicated LDAP password bind connection")
		}
	}()

	err := conn.Bind(dn, password)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return withCancellationCause(ctx, ctxErr)
	}
	if err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}
	return nil
}

func withCancellationCause(ctx context.Context, err error) error {
	cause := context.Cause(ctx)
	if errors.Is(err, cause) {
		return err
	}
	return errors.Join(err, cause)
}

type authBindConn struct {
	*ldap.Conn
	raw net.Conn
}

func (conn *authBindConn) Close() error {
	if conn == nil {
		return nil
	}
	var rawErr, ldapErr error
	if conn.raw != nil {
		rawErr = conn.raw.Close()
	}
	if conn.Conn != nil {
		ldapErr = conn.Conn.Close()
	}
	return errors.Join(rawErr, ldapErr)
}

func (c *ADClient) openAuthBindConn() (*authBindConn, error) {
	return c.openAuthBindConnContext(context.Background())
}

func (c *ADClient) openAuthBindConnContext(ctx context.Context) (*authBindConn, error) {
	if c == nil || strings.TrimSpace(c.serverHost) == "" {
		return nil, errors.New("missing LDAP server host")
	}
	if !c.useTLS {
		return nil, errors.New("password authentication requires verified TLS; enable ldap.use_tls and trust the domain CA")
	}
	host := strings.TrimSpace(c.serverHost)
	trust := c.tlsConfig
	if trust == nil {
		var err error
		trust, err = loadLDAPTLSConfig(c.logger, host, "")
		if err != nil {
			return nil, err
		}
	}
	server := c.serverURL
	if server == "" {
		server = "ldap://" + net.JoinHostPort(host, serviceport.LDAPText())
	}
	return dialAuthBindConnContext(ctx, server, trust, c.dialer, c.loopGuard)
}

func ldapTLSConfig(host string) *tls.Config {
	return &tls.Config{ServerName: strings.TrimSuffix(host, "."), MinVersion: tls.VersionTLS12}
}

func loadLDAPTLSConfig(appLogger *logging.Logger, host, path string) (*tls.Config, error) {
	trust, err := ldaptransport.NewTrust(appLogger, ldaptransport.Policy{CAFile: path})
	if err != nil {
		return nil, fmt.Errorf("prepare LDAP authentication trust: %w", err)
	}
	config, err := trust.TLSConfig(host)
	if err != nil {
		return config, fmt.Errorf("configure LDAP authentication TLS: %w", err)
	}
	return config, nil
}

func dialAuthBindConn(server string, config *tls.Config) (*authBindConn, error) {
	return dialAuthBindConnContext(context.Background(), server, config, nil, nil)
}

func dialAuthBindConnContext(ctx context.Context, server string, config *tls.Config, dialer ContextDialer, guard *netutil.LoopGuard) (*authBindConn, error) {
	if config == nil || config.InsecureSkipVerify || config.ServerName == "" {
		return nil, errors.New("password authentication requires TLS certificate and hostname verification")
	}
	config = config.Clone()
	if config.MinVersion < tls.VersionTLS12 {
		config.MinVersion = tls.VersionTLS12
	}
	conn, raw, err := (ldaptransport.Transport{LoopGuard: guard}).Dial(ctx, server, config, dialer, nil)
	if err != nil {
		return nil, fmt.Errorf("open LDAP password bind connection: %w", err)
	}
	deadline := time.Now().Add(ldapIOTimeout)
	if total, ok := ctx.Deadline(); ok && total.Before(deadline) {
		deadline = total
	}
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, closeFailedLDAPSetup(conn, fmt.Errorf("set LDAP password bind deadline: %w", err))
	}
	if err := ctx.Err(); err != nil {
		return nil, closeFailedLDAPSetup(conn, err)
	}
	return &authBindConn{Conn: conn, raw: raw}, nil
}
