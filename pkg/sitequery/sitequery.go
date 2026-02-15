// Package sitequery provides Active Directory site detection and queries.
package sitequery

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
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
