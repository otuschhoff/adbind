package sspimachine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/ldap/v3"
)

// Dial is wired to the release-gated constructor, never a keytab/NTLM fallback.
// Even TLS/network work remains blocked until native qualification is complete.
func Dial(ctx context.Context, opts Options, server string, trust *tls.Config, dialer ldaptransport.Dialer, proxy bool) (*ldap.Conn, net.Conn, error) {
	if ctx == nil {
		return nil, nil, errors.New("SSPI LDAP dial requires a context")
	}
	if err := validateOptions(opts); err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("start SSPI LDAP dial: %w", err)
	}
	if err := credentialbackend.RequireAvailable(credentialbackend.SSPI); err != nil {
		return nil, nil, fmt.Errorf("start SSPI LDAP dial: %w", err)
	}
	return dialWithFactory(ctx, opts, server, trust, dialer, proxy, New)
}

func dialWithFactory(ctx context.Context, opts Options, server string, trust *tls.Config, dialer ldaptransport.Dialer, proxy bool,
	factory func(context.Context, Options, *tls.ConnectionState) (*Client, error),
) (*ldap.Conn, net.Conn, error) {
	if err := validateOptions(opts); err != nil {
		return nil, nil, err
	}
	endpoint, endpointErr := ldaptransport.Endpoint(server)
	if endpointErr != nil {
		return nil, nil, fmt.Errorf("parse SSPI LDAP endpoint: %w", endpointErr)
	}
	if endpoint.Hostname() != opts.DC {
		return nil, nil, &ldaptransport.ProtectionError{Host: endpoint.Hostname(), Err: errors.New("SSPI target differs from the pinned DC")}
	}
	var owner *Client
	conn, raw, err := ldaptransport.DialMachine(ctx, server, trust, dialer, nil, ldaptransport.MachineBind{
		SPN: "ldap/" + opts.DC + "@" + strings.ToUpper(opts.Domain), Protection: opts.Protection, Proxy: proxy,
		NewContext: func(ctx context.Context, state *tls.ConnectionState) (ldaptransport.MachineClient, error) {
			var err error
			owner, err = prepareMachineContext(ctx, opts, state, factory)
			if err != nil {
				return nil, err
			}
			return owner, nil
		},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("bind SSPI LDAP machine context: %w", err)
	}
	if owner == nil {
		return nil, nil, errors.Join(errors.New("SSPI bind completed without a machine context"), closeLDAP(conn))
	}
	if err := verifyDirectory(ctx, conn, raw, owner); err != nil {
		return nil, nil, errors.Join(err, closeLDAP(conn), owner.DeleteSecContext())
	}
	return conn, &ownedConnection{Conn: raw, ldap: conn, owner: owner}, nil
}

func prepareMachineContext(ctx context.Context, opts Options, state *tls.ConnectionState,
	factory func(context.Context, Options, *tls.ConnectionState) (*Client, error),
) (*Client, error) {
	client, err := factory(ctx, opts, state)
	if err != nil {
		if client != nil {
			err = errors.Join(err, client.DeleteSecContext())
		}
		return nil, err
	}
	if client == nil {
		return nil, errors.New("SSPI factory returned no machine context")
	}
	if opts.Protection == "gss_seal" {
		if err := client.RequireConfidentiality(); err != nil {
			return nil, errors.Join(err, client.DeleteSecContext())
		}
	}
	return client, nil
}

type ownedConnection struct {
	net.Conn
	ldap  *ldap.Conn
	owner *Client
	once  sync.Once
	err   error
}

func (c *ownedConnection) Close() error {
	if c == nil {
		return nil
	}
	c.once.Do(func() {
		var err error
		if c.Conn != nil {
			err = c.Conn.Close()
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
				err = nil
			}
		}
		c.err = errors.Join(err, closeLDAP(c.ldap), c.owner.DeleteSecContext())
	})
	return c.err
}

func closeLDAP(conn *ldap.Conn) error {
	if conn == nil {
		return nil
	}
	if err := conn.Close(); err != nil {
		// The transport may already be closed by cancellation or the connection owner.
		if !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			return fmt.Errorf("close SSPI LDAP connection: %w", err)
		}
	}
	return nil
}
