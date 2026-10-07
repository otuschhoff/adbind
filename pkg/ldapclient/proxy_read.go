package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/stats"
)

func (c *ADClient) ProxyCredentialTrustGeneration() string {
	if c == nil || c.trust == nil {
		return ""
	}
	return fmt.Sprintf("%x", c.trust.Fingerprint())
}

func (c *ADClient) ProxyReadReady() bool {
	return c != nil && c.proxySearch && c.conn != nil && !c.conn.IsClosing()
}

func (c *ADClient) ProxyReadContext(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if !c.ProxyReadReady() {
		return nil, ldap.NewError(ldap.LDAPResultUnavailable, errors.New("protected bounded machine session is unavailable"))
	}
	start := time.Now()
	stats.IncLDAP()
	result, err := ldaputil.SearchBounded(ctx, c.conn, request, ldaptransport.ProxyFrameLimit)
	if err == nil && c.conn.IsClosing() {
		err = ldap.NewError(ldap.ErrorNetwork, errors.New("LDAP session closed before complete search selection"))
		result = nil
	}
	stats.ObserveDCLDAPQuery(c.serverHost, "proxy.search", "ADClient.ProxyReadContext", time.Since(start), err)
	return result, err
}
