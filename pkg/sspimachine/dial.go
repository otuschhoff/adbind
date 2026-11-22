package sspimachine

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

// Dial is wired to the release-gated constructor, never a keytab/NTLM fallback.
// Even TLS/network work remains blocked until native qualification is complete.
func Dial(ctx context.Context, opts Options, server string, trust *tls.Config, dialer ldaptransport.Dialer, proxy bool) (*ldap.Conn, net.Conn, error) {
	if err := validateOptions(opts); err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := credentialbackend.RequireAvailable(credentialbackend.SSPI); err != nil {
		return nil, nil, err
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
		return nil, nil, endpointErr
	}
	if endpoint.Hostname() != opts.DC {
		return nil, nil, &ldaptransport.ProtectionError{Host: endpoint.Hostname(), Err: errors.New("SSPI target differs from the pinned DC")}
	}
	var owner *Client
	conn, raw, err := ldaptransport.DialMachine(ctx, server, trust, dialer, nil, ldaptransport.MachineBind{
		SPN: "ldap/" + opts.DC + "@" + strings.ToUpper(opts.Domain), Protection: opts.Protection, Proxy: proxy,
		NewContext: func(ctx context.Context, state *tls.ConnectionState) (ldaptransport.MachineClient, error) {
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
			owner = client
			if opts.Protection == "gss_seal" {
				if err := client.RequireConfidentiality(); err != nil {
					return nil, errors.Join(err, client.DeleteSecContext())
				}
			}
			return client, nil
		},
	})
	if err != nil {
		return nil, nil, err
	}
	if err := verifyDirectory(ctx, conn, raw, owner); err != nil {
		conn.Close()
		return nil, nil, errors.Join(err, owner.DeleteSecContext())
	}
	return conn, &ownedConnection{Conn: raw, ldap: conn, owner: owner}, nil
}

type ownedConnection struct {
	net.Conn
	ldap  *ldap.Conn
	owner *Client
	once  sync.Once
	err   error
}

func (c *ownedConnection) Close() error {
	c.once.Do(func() {
		err := c.Conn.Close()
		if errors.Is(err, net.ErrClosed) {
			err = nil
		}
		c.ldap.Close()
		c.err = errors.Join(err, c.owner.DeleteSecContext())
	})
	return c.err
}
