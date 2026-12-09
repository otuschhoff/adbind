package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/otuschhoff/adbind/internal/domainname"
	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/sitequery"
)

// A trustedDomainSession owns one protected connection for one metadata read.
type trustedDomainSession struct {
	searcher *persistentSearcher
	baseDN   string
}

func (s *trustedDomainSession) domainGUID() (string, error) {
	guid, err := domaininfo.NewDomainInfo(s.searcher, s.baseDN).GetDomainGUID("")
	return guid, errors.Join(err, s.searcher.conn.Close())
}

func (s *trustedDomainSession) sites() ([]string, error) {
	sites, err := sitequery.NewSiteQuery(s.searcher, s.baseDN).ListSites()
	return sites, errors.Join(err, s.searcher.conn.Close())
}

// waitForTrustedLDAPDC requires a concrete LDAP-enabled DC, never a bare domain.
func (c *ADClient) waitForTrustedLDAPDC(dnsDomain string) (dcrouter.DC, error) {
	domain := domainname.Normalize(dnsDomain)
	if domain == "" {
		return dcrouter.DC{}, errors.New("trusted domain DNS name is empty")
	}
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return dcrouter.DC{}, fmt.Errorf("start trusted LDAP discovery: %w", err)
	}
	router := c.routing.GetDomainRouter(domain)
	if dc, ok := router.GetDCWithRole(dcrouter.DCRoleLDAP); ok && strings.TrimSpace(dc.FQDN) != "" {
		return dc, nil
	}

	ready := make(chan dcrouter.DC, 1)
	unsubscribe := router.AddOnDcRoleAddLDAP(func(_ string, dc *dcrouter.DC) { offerTrustedLDAPDC(ready, dc) })
	defer unsubscribe()
	if dc, ok := router.GetDCWithRole(dcrouter.DCRoleLDAP); ok && strings.TrimSpace(dc.FQDN) != "" {
		return dc, nil
	}
	c.logger.Infof("[TRUSTED-LDAP] Waiting for LDAP-enabled DCs in trusted domain %s", domain)
	if dc, ok := lookupTrustedLDAPDC(ctx, domain, c.resolver); ok {
		return dc, nil
	}
	select {
	case dc := <-ready:
		if err := ctx.Err(); err != nil {
			return dcrouter.DC{}, fmt.Errorf("wait for trusted LDAP controller: %w", err)
		}
		return dc, nil
	case <-ctx.Done():
		return dcrouter.DC{}, fmt.Errorf("wait for trusted LDAP controller: %w", ctx.Err())
	}
}

func offerTrustedLDAPDC(ready chan<- dcrouter.DC, dc *dcrouter.DC) {
	if dc == nil || strings.TrimSpace(dc.FQDN) == "" {
		return
	}
	select {
	case ready <- *dc:
	default:
	}
}

func lookupTrustedLDAPDC(ctx context.Context, domain string, resolver *dns.CachingResolver) (dcrouter.DC, bool) {
	if resolver == nil {
		return dcrouter.DC{}, false
	}
	_, records, err := resolver.LookupSRV(ctx, "_ldap._tcp.dc._msdcs."+domain+".")
	if err != nil || len(records) == 0 {
		return dcrouter.DC{}, false
	}
	return dcrouter.DC{FQDN: strings.TrimSuffix(records[0].Target, ".")}, true
}

func (c *ADClient) openTrustedDomainSession(dnsDomain string) (*trustedDomainSession, error) {
	domain := domainname.Normalize(dnsDomain)
	if domain == "" {
		return nil, errors.New("trusted domain DNS name is empty")
	}
	if c.kerberosKeytab == "" || c.kerberosPrincipal == "" {
		return nil, errors.New("kerberos credentials are required for trusted domain lookup")
	}
	if c.dnsDomain == "" {
		return nil, errors.New("joined domain DNS name is empty")
	}
	dc, err := c.waitForTrustedLDAPDC(domain)
	if err != nil {
		return nil, err
	}
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	policy := ldaptransport.Policy{}
	if c.trust != nil {
		policy = c.trust.Policy()
	}
	baseDN := domaininfo.DomainToBaseDN(domain)
	client, err := NewADClientContext(ctx, c.logger, Config{
		Routing: c.routing,
		Metrics: c.metrics,
		Server:  "ldap://" + net.JoinHostPort(dc.FQDN, serviceport.LDAPText()), BaseDN: baseDN,
		DNSDomain: domain, Domain: c.domain, UseTLS: true, Trust: c.trust, Dialer: c.dialer,
		Protection: policy.Protection, TLSCAFile: policy.CAFile, TLSRevocation: policy.Revocation,
		KerberosKeytab: c.kerberosKeytab, KerberosPrincipal: c.kerberosPrincipal,
		KerberosServiceSPN: "ldap/" + dc.FQDN + "@" + strings.ToUpper(domain), DebugLDAP: c.debugLDAP,
		Records: c.records,
	})
	if err != nil {
		return nil, err
	}
	searcher := newPersistentSearcher(c.logger, client.conn, client.serverHost, c.debugLDAP, c.metrics, c.cacheWriter)
	searcher.ctx = ctx
	return &trustedDomainSession{searcher: searcher, baseDN: baseDN}, nil
}

// GetTrustedDomainGUID reads a trusted domain through a separately owned session.
func (c *ADClient) GetTrustedDomainGUID(dnsDomain string) (string, error) {
	session, err := c.openTrustedDomainSession(dnsDomain)
	if err != nil {
		return "", err
	}
	return session.domainGUID()
}

// GetTrustedDomainSites reads the trusted domain's own configuration partition.
func (c *ADClient) GetTrustedDomainSites(dnsDomain string) ([]string, error) {
	session, err := c.openTrustedDomainSession(dnsDomain)
	if err != nil {
		return nil, err
	}
	return session.sites()
}
