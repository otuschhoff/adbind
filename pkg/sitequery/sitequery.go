// Package sitequery provides Active Directory site detection and queries.
package sitequery

import (
	"fmt"
	"net"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/sitedetect"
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
		return "", err
	}

	site := rootEntry.GetAttributeValue("msDS-SiteName")
	if site == "" {
		return "", fmt.Errorf("msDS-SiteName is empty")
	}

	return site, nil
}

// ListSites returns the Active Directory site names from the configuration partition.
func (sq *SiteQuery) ListSites() ([]string, error) {
	rootEntry, err := sq.domainInfo.GetRootDSE([]string{"configurationNamingContext"})
	if err != nil {
		return nil, err
	}

	configNC, err := ldapattr.SingleAttribute(rootEntry, "configurationNamingContext")
	if err != nil {
		return nil, err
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
	rootEntry, err := sq.domainInfo.GetRootDSE([]string{"configurationNamingContext"})
	if err != nil {
		return nil, err
	}

	configNC, err := ldapattr.SingleAttribute(rootEntry, "configurationNamingContext")
	if err != nil {
		return nil, err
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
	return detector.DetectSite(ip)
}

// GetClientSiteWithFallback attempts to detect the client's site using multiple methods:
// 1. CLDAP ping to the connected DC (UDP-based, fastest, least invasive)
// 2. LDAP rootDSE query (TCP-based, more reliable but slower)
//
// The CLDAP method sends a NETLOGON ping which tells the DC to identify the client's
// site based on the client's source IP address. This is how Windows clients typically
// detect their site.
//
// The LDAP fallback queries the msDS-SiteName attribute which represents where this
// AD client connection endpoint is located (not necessarily the client's actual site).
//
// Parameters:
// - serverHost: The LDAP server hostname to contact for CLDAP ping
// - clientAddr: The client's IP address to send in the CLDAP request for site detection
//
// Returns the detection method used ("CLDAP" or "LDAP") and the site name,
// or an error if both methods fail.
func (sq *SiteQuery) GetClientSiteWithFallback(serverHost, clientAddr string) (method string, site string, err error) {
	// Note: GetClientSiteViaCLDAP would be called here if CLDAP functionality
	// is available from the parent ADClient. For now, we implement LDAP fallback.
	// This method is intended to be called with CLDAP support from the ADClient wrapper.

	// Fallback to LDAP rootDSE query
	detectedSite, err := sq.GetClientSiteName()
	if err == nil && detectedSite != "" {
		return "LDAP", detectedSite, nil
	}

	return "", "", fmt.Errorf("site detection failed: LDAP query returned: %v", err)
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
