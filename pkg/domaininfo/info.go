// Package domaininfo reads Active Directory domain and forest metadata over LDAP.
package domaininfo

import (
	"errors"
	"fmt"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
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
	if d == nil || d.searcher == nil {
		return nil, errors.New("domain info searcher is not configured")
	}
	rootReq := ldap.NewSearchRequest(
		"",
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)",
		attributes,
		nil,
	)

	rootRes, err := d.searcher.Search(rootReq)
	if err != nil {
		return nil, fmt.Errorf("rootDSE search failed: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(rootRes, "rootDSE")
	if err != nil {
		return nil, fmt.Errorf("rootDSE result: %w", err)
	}
	return entry, nil
}

// GetNetBIOSName retrieves the NetBIOS domain name from Active Directory configuration.
// The NetBIOS name is stored in the Partitions container's crossRef object.
func (d *DomainInfo) GetNetBIOSName() (string, error) {
	rootEntry, err := d.GetRootDSE([]string{schema.RootDSEDefaultNamingContext, schema.RootDSEConfigurationNamingContext})
	if err != nil {
		return "", err
	}

	defaultNC, err := ldapattr.SingleAttribute(rootEntry, schema.RootDSEDefaultNamingContext)
	if err != nil {
		return "", fmt.Errorf("read default naming context from root DSE: %w", err)
	}
	configNC, err := ldapattr.SingleAttribute(rootEntry, schema.RootDSEConfigurationNamingContext)
	if err != nil {
		return "", fmt.Errorf("read configuration naming context from root DSE: %w", err)
	}

	partitionsDN := "CN=Partitions," + configNC
	filter := fmt.Sprintf("(&(%s=crossRef)(nCName=%s))", schema.AttrObjectClass, adldap.EscapeFilter(defaultNC))
	partitionsReq := ldap.NewSearchRequest(
		partitionsDN,
		ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 0, 0, false,
		filter,
		[]string{"nETBIOSName"},
		nil,
	)

	partitionsRes, err := d.searcher.Search(partitionsReq)
	if err != nil {
		return "", fmt.Errorf("partitions search failed: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(partitionsRes, "crossRef")
	if err != nil {
		return "", fmt.Errorf("read partitions search result: %w", err)
	}
	name, err := ldapattr.SingleAttribute(entry, "nETBIOSName")
	if err != nil {
		return "", fmt.Errorf("read NetBIOS name from partitions cross-reference: %w", err)
	}
	return name, nil
}

// GetDomainGUID retrieves the objectGUID for the domain.
// If baseDNOverride is provided, uses that instead of the default base DN.
func (d *DomainInfo) GetDomainGUID(baseDNOverride string) (string, error) {
	if d == nil || d.searcher == nil {
		return "", errors.New("domain info searcher is not configured")
	}
	baseDN := d.baseDN
	if baseDNOverride != "" {
		baseDN = baseDNOverride
	}
	if baseDN == "" {
		return "", errors.New("base DN is not configured")
	}

	searchRequest := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=*)",
		[]string{schema.AttrObjectGUID},
		nil,
	)

	result, err := d.searcher.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("domain GUID search failed: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(result, schema.AttrObjectGUID)
	if err != nil {
		return "", fmt.Errorf("read domain GUID search result: %w", err)
	}
	guidRaw, err := ldapattr.SingleAttribute(entry, schema.AttrObjectGUID)
	if err != nil {
		return "", fmt.Errorf("read domain GUID attribute: %w", err)
	}
	guid := ldapattr.FormatGUID([]byte(guidRaw))
	if guid == "" {
		return "", &ldapattr.MappingError{Attribute: schema.AttrObjectGUID, Kind: ldapattr.ErrInvalidMapping}
	}

	return guid, nil
}

// GetForestName retrieves the forest root DNS domain name from the root DSE.
func (d *DomainInfo) GetForestName() (string, error) {
	rootEntry, err := d.GetRootDSE([]string{schema.RootDSERootDomainNamingContext})
	if err != nil {
		return "", err
	}

	rootNC, err := ldapattr.SingleAttribute(rootEntry, schema.RootDSERootDomainNamingContext)
	if err != nil {
		return "", fmt.Errorf("read forest naming context from root DSE: %w", err)
	}
	forest := DNToDomain(rootNC)
	if forest == "" {
		return "", errors.New("root domain naming context is empty")
	}

	return forest, nil
}

// DomainToBaseDN converts a DNS domain name to an LDAP DN.
// Example: "example.com" → "DC=example,DC=com"
func DomainToBaseDN(domain string) string {
	parts := strings.Split(domain, ".")
	for i, part := range parts {
		parts[i] = "DC=" + ldap.EscapeDN(part)
	}
	return strings.Join(parts, ",")
}

// DNToDomain converts an LDAP distinguished name to a DNS domain.
// Extracts DC components and joins them with dots.
// Example: "DC=example,DC=com" → "example.com"
func DNToDomain(dn string) string {
	parsed, err := adldap.ParseDN(dn)
	if err != nil {
		return ""
	}
	rdns := parsed.RDNs()
	parts := make([]string, 0, len(rdns))
	for _, rdn := range rdns {
		for _, attr := range rdn.Attributes {
			if strings.EqualFold(attr.Type, "DC") {
				parts = append(parts, attr.Value)
			}
		}
	}
	return strings.Join(parts, ".")
}
