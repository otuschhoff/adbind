// Package site provides Active Directory site queries, subnet parsing, and
// IPv4-to-site detection.
package site

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
)

// Subnet represents an AD site and its associated subnet.
type Subnet struct {
	Site   string
	Subnet *net.IPNet
}

// ListSitesQuery defines the LDAP search parameters for site discovery.
type ListSitesQuery interface {
	// QueryRootDSE returns root DSE with specified attributes
	QueryRootDSE(attributes []string) (map[string][]string, error)
	// SearchSites finds all sites in AD
	SearchSites() ([]*Info, error)
}

// Info holds site information from AD.
type Info struct {
	Name string
}

// SubnetDetector finds which AD site a client IP belongs to based on subnet mappings.
type SubnetDetector struct {
	subnets []Subnet
}

// NewSubnetDetector creates a subnet detector with given site subnet mappings.
func NewSubnetDetector(subnets []Subnet) *SubnetDetector {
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

// ParseSubnets converts LDAP subnet entries into Subnet records.
// Expects entries with "cn" (CIDR notation) and "siteObject" (DN of site) attributes.
// Skips entries that fail CIDR parsing or site name extraction.
func ParseSubnets(subnetEntries []map[string]string) []Subnet {
	results := make([]Subnet, 0, len(subnetEntries))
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

		results = append(results, Subnet{Site: siteName, Subnet: ipnet})
	}
	return results
}

// SortSiteNames orders site names lexicographically in place.
func SortSiteNames(sites []string) {
	sort.Strings(sites)
}

// ExtractSiteNames converts Info records to sorted names.
func ExtractSiteNames(sites []*Info) []string {
	names := make([]string, 0, len(sites))
	for _, site := range sites {
		if site.Name != "" {
			names = append(names, site.Name)
		}
	}
	SortSiteNames(names)
	return names
}
