// Package sitedetect parses Active Directory site records and matches IPv4
// addresses to sites using subnet mappings.
package sitedetect

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
)

// SiteSubnet represents an AD site and its associated subnet.
type SiteSubnet struct {
	Site   string
	Subnet *net.IPNet
}

// ListSitesQuery defines the LDAP search parameters for site discovery.
type ListSitesQuery interface {
	// QueryRootDSE returns root DSE with specified attributes
	QueryRootDSE(attributes []string) (map[string][]string, error)
	// SearchSites finds all sites in AD
	SearchSites() ([]*SiteInfo, error)
}

// SiteInfo holds site information from AD.
type SiteInfo struct {
	Name string
}

// SubnetDetector finds which AD site a client IP belongs to based on subnet mappings.
type SubnetDetector struct {
	subnets []SiteSubnet
}

// NewSubnetDetector creates a subnet detector with given site subnet mappings.
func NewSubnetDetector(subnets []SiteSubnet) *SubnetDetector {
	return &SubnetDetector{subnets: subnets}
}

// DetectSite finds the most specific subnet that contains the given IP address.
// Returns the site name if a match is found, empty string otherwise.
// Matching uses the most specific (longest) prefix match.
func (sd *SubnetDetector) DetectSite(ip net.IP) (string, error) {
	if ip == nil {
		return "", errors.New("client IP is empty")
	}
	clientIP := ip.To4()
	if clientIP == nil {
		return "", errors.New("client IP is not IPv4")
	}

	bestSite := ""
	bestMask := -1
	for _, subnet := range sd.subnets {
		if subnet.Subnet == nil || subnet.Subnet.IP.To4() == nil {
			continue
		}
		if subnet.Subnet.Contains(clientIP) {
			ones, _ := subnet.Subnet.Mask.Size()
			if ones > bestMask {
				bestMask = ones
				bestSite = subnet.Site
			}
		}
	}

	if bestSite == "" {
		return "", fmt.Errorf("no matching site subnet for %s", clientIP.String())
	}

	return bestSite, nil
}

// ParseSiteNameFromDN extracts the site name from an LDAP distinguished name.
// DN format: CN=SiteName,CN=Sites,...
// Returns empty string if parsing fails.
func ParseSiteNameFromDN(dn string) string {
	if dn == "" {
		return ""
	}
	parts := strings.SplitN(dn, ",", 2)
	if len(parts) == 0 {
		return ""
	}
	cn := parts[0]
	if !strings.HasPrefix(strings.ToLower(cn), "cn=") {
		return ""
	}
	return cn[3:]
}

// ParseSubnets converts LDAP subnet entries into SiteSubnet records.
// Expects entries with "cn" (CIDR notation) and "siteObject" (DN of site) attributes.
// Skips entries that fail CIDR parsing or site name extraction.
func ParseSubnets(subnetEntries []map[string]string) []SiteSubnet {
	results := make([]SiteSubnet, 0, len(subnetEntries))
	for _, entry := range subnetEntries {
		cidr := entry["cn"]
		if cidr == "" {
			continue
		}
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil || ipnet == nil {
			continue
		}

		siteDN := entry["siteObject"]
		siteName := ParseSiteNameFromDN(siteDN)
		if siteName == "" {
			continue
		}

		results = append(results, SiteSubnet{Site: siteName, Subnet: ipnet})
	}
	return results
}

// SortSiteNames orders site names lexicographically in place.
func SortSiteNames(sites []string) {
	sort.Strings(sites)
}

// ExtractSiteNames converts SiteInfo records to sorted names.
func ExtractSiteNames(sites []*SiteInfo) []string {
	names := make([]string, 0, len(sites))
	for _, site := range sites {
		if site.Name != "" {
			names = append(names, site.Name)
		}
	}
	SortSiteNames(names)
	return names
}
