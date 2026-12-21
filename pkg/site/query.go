package site

import (
	"errors"
	"fmt"
	"net"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

// Searcher interface abstracts LDAP search operations for dependency injection.
type Searcher interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
}

// Query handles site detection and queries against Active Directory.
type Query struct {
	conn       Searcher
	domainInfo *domaininfo.DomainInfo
}

// NewQuery creates a new Query instance.
func NewQuery(conn Searcher, baseDN string) *Query {
	return &Query{
		conn:       conn,
		domainInfo: domaininfo.NewDomainInfo(conn, baseDN),
	}
}

// GetClientSiteName retrieves the client's site name via rootDSE query.
// The msDS-SiteName attribute indicates the site associated with the LDAP connection endpoint.
func (sq *Query) GetClientSiteName() (string, error) {
	if sq == nil || sq.domainInfo == nil {
		return "", errors.New("site query is not configured")
	}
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

func (sq *Query) configurationNamingContext(purpose string) (string, error) {
	if sq == nil || sq.conn == nil || sq.domainInfo == nil {
		return "", errors.New("site query is not configured")
	}
	rootEntry, err := sq.domainInfo.GetRootDSE([]string{schema.RootDSEConfigurationNamingContext})
	if err != nil {
		return "", fmt.Errorf("read %s configuration from rootDSE: %w", purpose, err)
	}
	configNC, err := ldapattr.SingleAttribute(rootEntry, schema.RootDSEConfigurationNamingContext)
	if err != nil {
		return "", fmt.Errorf("decode %s configuration naming context: %w", purpose, err)
	}
	return configNC, nil
}

func (sq *Query) searchConfigEntries(searchBase, filter, attribute string, attrs []string) ([]*ldap.Entry, error) {
	searchRequest := ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		attrs,
		nil,
	)
	result, err := sq.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("%s search failed: %w", attribute, err)
	}
	if result == nil {
		return nil, &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrInvalidMapping}
	}
	for _, entry := range result.Entries {
		if entry == nil {
			return nil, &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrInvalidMapping}
		}
	}
	return result.Entries, nil
}

// ListSites returns the Active Directory site names from the configuration partition.
func (sq *Query) ListSites() ([]string, error) {
	configNC, err := sq.configurationNamingContext("site")
	if err != nil {
		return nil, err
	}
	entries, err := sq.searchConfigEntries("CN=Sites,"+configNC, "(objectClass=site)", "site", []string{"cn"})
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if name := entry.GetEqualFoldAttributeValue("cn"); name != "" {
			names = append(names, name)
		}
	}
	SortSiteNames(names)
	return names, nil
}

// ListSiteSubnets returns all AD site subnet mappings.
func (sq *Query) ListSiteSubnets() ([]Subnet, error) {
	configNC, err := sq.configurationNamingContext("subnet")
	if err != nil {
		return nil, err
	}
	entries, err := sq.searchConfigEntries("CN=Subnets,CN=Sites,"+configNC, "(objectClass=subnet)", "subnet", []string{"cn", "siteObject"})
	if err != nil {
		return nil, err
	}
	subnets := make([]Subnet, 0, len(entries))
	for _, entry := range entries {
		subnet, ok := parseSubnetEntry(
			entry.GetEqualFoldAttributeValue("cn"),
			entry.GetEqualFoldAttributeValue("siteObject"),
		)
		if ok {
			subnets = append(subnets, subnet)
		}
	}
	return subnets, nil
}

// DetectClientSiteBySubnet determines the client site by matching the IP to known subnets.
func (sq *Query) DetectClientSiteBySubnet(ip net.IP) (string, error) {
	subnets, err := sq.ListSiteSubnets()
	if err != nil {
		return "", err
	}
	detector := NewSubnetDetector(subnets)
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
func (sq *Query) GetClientSiteWithFallback(_, _ string) (string, string, error) {
	detectedSite, err := sq.GetClientSiteName()
	if err == nil && detectedSite != "" {
		return "LDAP", detectedSite, nil
	}

	return "", "", fmt.Errorf("site detection failed: LDAP query returned: %w", err)
}
