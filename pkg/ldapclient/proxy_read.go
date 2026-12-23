package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/ldap/v3"
)

// ProxyCredentialTrustGeneration returns the trust snapshot's hexadecimal
// fingerprint, or an empty string if the client has no trust snapshot.
func (c *ADClient) ProxyCredentialTrustGeneration() string {
	if c == nil || c.trust == nil {
		return ""
	}
	return fmt.Sprintf("%x", c.trust.Fingerprint())
}

// ProxyReadReady reports whether bounded proxy reads are enabled and the
// underlying connection exists and is not closing. It does not probe the DC.
func (c *ADClient) ProxyReadReady() bool {
	return c != nil && c.proxySearch && c.conn != nil && !c.conn.IsClosing()
}

// ProxyReadContext runs a bounded search on the existing protected machine
// connection. An already canceled context is rejected before dispatch;
// cancellation errors retain the context status and any custom cause.
func (c *ADClient) ProxyReadContext(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return c.machineReadContext(ctx, request, ldaptransport.ProxyFrameLimit, "proxy.search", "ADClient.ProxyReadContext")
}

const maxMachineReadBytes = 32 << 20

// MachineReadContext retains per-frame protocol bounds while allowing complete
// pages for the independently bounded automount snapshot reader.
func (c *ADClient) MachineReadContext(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return c.BoundedMachineReadContext(ctx, request, maxMachineReadBytes)
}

// BoundedMachineReadContext searches on the existing protected machine
// connection, with a result budget from 1 byte through 32 MiB. The operation
// requires ProxyReadReady and does not write persistent object hints.
func (c *ADClient) BoundedMachineReadContext(ctx context.Context, request *ldap.SearchRequest, maxBytes int) (*ldap.SearchResult, error) {
	if maxBytes < 1 || maxBytes > maxMachineReadBytes {
		return nil, fmt.Errorf("machine read byte bound must be between 1 and %d", maxMachineReadBytes)
	}
	return c.machineReadContext(ctx, request, maxBytes, "machine.search", "ADClient.MachineReadContext")
}

func (c *ADClient) machineReadContext(ctx context.Context, request *ldap.SearchRequest, maxBytes int, queryType, method string) (*ldap.SearchResult, error) {
	if ctx == nil {
		return nil, errors.New("bounded LDAP search requires context")
	}
	if !c.ProxyReadReady() {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("protected bounded machine session is unavailable")}
	}
	// SearchAsync can queue a request before observing context cancellation.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("before bounded LDAP search: %w", withCancellationCause(ctx, err))
	}
	start := time.Now()
	c.metrics.IncLDAP()
	result, err := ldaputil.SearchBounded(ctx, c.conn, request, maxBytes)
	if err == nil && c.conn.IsClosing() {
		err = ldap.NewError(ldap.ErrorNetwork, errors.New("LDAP session closed before complete search selection"))
		result = nil
	}
	c.metrics.ObserveDCLDAPQuery(c.serverHost, queryType, method, time.Since(start), err)
	if status := ctx.Err(); status != nil && errors.Is(err, status) {
		err = withCancellationCause(ctx, err)
	}
	return result, err
}
