// Package sitequery provides Active Directory site detection and queries.
package sitequery

import (
	"errors"
	"fmt"
	"net"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/sitedetect"
	"github.com/otuschhoff/ldap/v3"
)

// Searcher interface abstracts LDAP search operations for dependency injection.
type Searcher interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
}

// SiteQuery handles site detection and queries against Active Directory.
type SiteQuery struct {
	conn       Searcher
	domainInfo *domaininfo.DomainInfo
}

// NewSiteQuery creates a new SiteQuery instance.
func NewSiteQuery(conn Searcher, baseDN string) *SiteQuery {
	return &SiteQuery{
		conn:       conn,
		domainInfo: domaininfo.NewDomainInfo(conn, baseDN),
	}
}

// GetClientSiteName retrieves the client's site name via rootDSE query.
// The msDS-SiteName attribute indicates the site associated with the LDAP connection endpoint.
func (sq *SiteQuery) GetClientSiteName() (string, error) {
	rootEntry, err := sq.domainInfo.GetRootDSE([]string{"msDS-SiteName"})
	if err != nil {
		return "", fmt.Errorf("read site name from rootDSE: %w", err)
	}

	site := rootEntry.GetAttributeValue("msDS-SiteName")
	if site == "" {
		return "", errors.New("msDS-SiteName is empty")
	}

	return site, nil
}

// ListSites returns the Active Directory site names from the configuration partition.
func (sq *SiteQuery) ListSites() ([]string, error) {
	rootEntry, err := sq.domainInfo.GetRootDSE([]string{schema.RootDSEConfigurationNamingContext})
	if err != nil {
		return nil, fmt.Errorf("read site configuration from rootDSE: %w", err)
	}

	configNC, err := ldapattr.SingleAttribute(rootEntry, schema.RootDSEConfigurationNamingContext)
	if err != nil {
		return nil, fmt.Errorf("decode site configuration naming context: %w", err)
	}

	searchBase := "CN=Sites," + configNC
	searchRequest := ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=site)",
		[]string{"cn"},
		nil,
	)

	result, err := sq.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("site search failed: %w", err)
	}
	if result == nil {
		return nil, &ldapattr.MappingError{Attribute: "site", Kind: ldapattr.ErrInvalidMapping}
	}
	for _, entry := range result.Entries {
		if entry == nil {
			return nil, &ldapattr.MappingError{Attribute: "site", Kind: ldapattr.ErrInvalidMapping}
		}
	}

	sites := sitedetect.ExtractSiteNames(siteInfoFromLDAPEntries(result.Entries))
	return sites, nil
}

// ListSiteSubnets returns all AD site subnet mappings.
func (sq *SiteQuery) ListSiteSubnets() ([]sitedetect.SiteSubnet, error) {
	rootEntry, err := sq.domainInfo.GetRootDSE([]string{schema.RootDSEConfigurationNamingContext})
	if err != nil {
		return nil, fmt.Errorf("read subnet configuration from rootDSE: %w", err)
	}

	configNC, err := ldapattr.SingleAttribute(rootEntry, schema.RootDSEConfigurationNamingContext)
	if err != nil {
		return nil, fmt.Errorf("decode subnet configuration naming context: %w", err)
	}

	searchBase := "CN=Subnets,CN=Sites," + configNC
	searchRequest := ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=subnet)",
		[]string{"cn", "siteObject"},
		nil,
	)

	result, err := sq.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("subnet search failed: %w", err)
	}
	if result == nil {
		return nil, &ldapattr.MappingError{Attribute: "subnet", Kind: ldapattr.ErrInvalidMapping}
	}
	for _, entry := range result.Entries {
		if entry == nil {
			return nil, &ldapattr.MappingError{Attribute: "subnet", Kind: ldapattr.ErrInvalidMapping}
		}
	}

	subnets := sitedetect.ParseSubnets(subnetEntriesFromLDAP(result.Entries))
	return subnets, nil
}

// DetectClientSiteBySubnet determines the client site by matching the IP to known subnets.
func (sq *SiteQuery) DetectClientSiteBySubnet(ip net.IP) (string, error) {
	subnets, err := sq.ListSiteSubnets()
	if err != nil {
		return "", err
	}
	detector := sitedetect.NewSubnetDetector(subnets)
	site, err := detector.DetectSite(ip)
	if err != nil {
		return site, fmt.Errorf("match client address to a site subnet: %w", err)
	}
	return site, nil
}

// GetClientSiteWithFallback is the LDAP-only compatibility fallback. ADClient
// owns the preceding CLDAP attempt. The host/address arguments are retained
// for source compatibility; this searcher only queries rootDSE msDS-SiteName,
// which describes the connection endpoint, not necessarily the client's site.
func (sq *SiteQuery) GetClientSiteWithFallback(_, _ string) (string, string, error) {
	detectedSite, err := sq.GetClientSiteName()
	if err == nil && detectedSite != "" {
		return "LDAP", detectedSite, nil
	}

	return "", "", fmt.Errorf("site detection failed: LDAP query returned: %w", err)
}

// subnetEntriesFromLDAP converts LDAP entries to map format for sitedetect.ParseSubnets.
func subnetEntriesFromLDAP(entries []*ldap.Entry) []map[string]string {
	results := make([]map[string]string, 0, len(entries))
	for _, entry := range entries {
		m := map[string]string{
			"cn":         entry.GetEqualFoldAttributeValue("cn"),
			"siteObject": entry.GetEqualFoldAttributeValue("siteObject"),
		}
		results = append(results, m)
	}
	return results
}

// siteInfoFromLDAPEntries converts LDAP site entries to sitedetect.SiteInfo.
func siteInfoFromLDAPEntries(entries []*ldap.Entry) []*sitedetect.SiteInfo {
	results := make([]*sitedetect.SiteInfo, 0, len(entries))
	for _, entry := range entries {
		name := entry.GetEqualFoldAttributeValue("cn")
		if name != "" {
			results = append(results, &sitedetect.SiteInfo{Name: name})
		}
	}
	return results
}
