package domaininfo

import (
	"fmt"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// Searcher defines the interface for LDAP search operations.
type Searcher interface {
	Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error)
}

// DomainInfo provides domain and forest metadata queries.
type DomainInfo struct {
	searcher Searcher
	baseDN   string
}

// NewDomainInfo creates a DomainInfo handler.
func NewDomainInfo(searcher Searcher, baseDN string) *DomainInfo {
	return &DomainInfo{
		searcher: searcher,
		baseDN:   baseDN,
	}
}

// GetRootDSE retrieves the root DSE (Directory Service Entry) with specified attributes.
// Root DSE contains forest and domain metadata accessible without authentication.
func (d *DomainInfo) GetRootDSE(attributes []string) (*ldap.Entry, error) {
	rootReq := ldap.NewSearchRequest(
		"",
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)",
		attributes,
		nil,
	)

	rootRes, err := d.searcher.Search(rootReq)
	if err != nil {
		return nil, fmt.Errorf("rootDSE search failed: %v", err)
	}
	if len(rootRes.Entries) == 0 {
		return nil, fmt.Errorf("rootDSE search returned no entries")
	}

	return rootRes.Entries[0], nil
}

// GetNetBIOSName retrieves the NetBIOS domain name from Active Directory configuration.
// The NetBIOS name is stored in the Partitions container's crossRef object.
func (d *DomainInfo) GetNetBIOSName() (string, error) {
	rootEntry, err := d.GetRootDSE([]string{"defaultNamingContext", "configurationNamingContext"})
	if err != nil {
		return "", err
	}

	defaultNC := rootEntry.GetAttributeValue("defaultNamingContext")
	configNC := rootEntry.GetAttributeValue("configurationNamingContext")
	if defaultNC == "" || configNC == "" {
		return "", fmt.Errorf("missing naming contexts in rootDSE")
	}

	partitionsDN := "CN=Partitions," + configNC
	filter := fmt.Sprintf("(&(objectClass=crossRef)(nCName=%s))", ldap.EscapeFilter(defaultNC))
	partitionsReq := ldap.NewSearchRequest(
		partitionsDN,
		ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 0, 0, false,
		filter,
		[]string{"nETBIOSName"},
		nil,
	)

	partitionsRes, err := d.searcher.Search(partitionsReq)
	if err != nil {
		return "", fmt.Errorf("partitions search failed: %v", err)
	}
	if len(partitionsRes.Entries) == 0 {
		return "", fmt.Errorf("no crossRef found for default naming context")
	}

	netbios := partitionsRes.Entries[0].GetAttributeValue("nETBIOSName")
	if netbios == "" {
		return "", fmt.Errorf("nETBIOSName is empty")
	}

	return netbios, nil
}

// GetDomainGUID retrieves the objectGUID for the domain.
// If baseDNOverride is provided, uses that instead of the default base DN.
func (d *DomainInfo) GetDomainGUID(baseDNOverride string) (string, error) {
	baseDN := d.baseDN
	if baseDNOverride != "" {
		baseDN = baseDNOverride
	}
	if baseDN == "" {
		return "", fmt.Errorf("base DN is not configured")
	}

	searchRequest := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=*)",
		[]string{"objectGUID"},
		nil,
	)

	result, err := d.searcher.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("domain GUID search failed: %v", err)
	}
	if len(result.Entries) == 0 {
		return "", fmt.Errorf("domain GUID search returned no entries")
	}

	guidRaw := result.Entries[0].GetRawAttributeValue("objectGUID")
	guid := ldapattr.FormatGUID(guidRaw)
	if guid == "" {
		return "", fmt.Errorf("domain GUID is empty")
	}

	return guid, nil
}

// GetForestName retrieves the forest root DNS domain name from the root DSE.
func (d *DomainInfo) GetForestName() (string, error) {
	rootEntry, err := d.GetRootDSE([]string{"rootDomainNamingContext"})
	if err != nil {
		return "", err
	}

	rootNC := rootEntry.GetAttributeValue("rootDomainNamingContext")
	forest := DNToDomain(rootNC)
	if forest == "" {
		return "", fmt.Errorf("root domain naming context is empty")
	}

	return forest, nil
}

// DomainToBaseDN converts a DNS domain name to an LDAP DN.
// Example: "example.com" → "DC=example,DC=com"
func DomainToBaseDN(domain string) string {
	parts := strings.Split(domain, ".")
	for i, part := range parts {
		parts[i] = "DC=" + part
	}
	return strings.Join(parts, ",")
}

// DNToDomain converts an LDAP distinguished name to a DNS domain.
// Extracts DC components and joins them with dots.
// Example: "DC=example,DC=com" → "example.com"
func DNToDomain(dn string) string {
	if dn == "" {
		return ""
	}
	components := strings.Split(dn, ",")
	parts := make([]string, 0, len(components))
	for _, component := range components {
		component = strings.TrimSpace(component)
		if strings.HasPrefix(strings.ToLower(component), "dc=") {
			parts = append(parts, component[3:])
		}
	}
	return strings.Join(parts, ".")
}
