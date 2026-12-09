// Package trustdomain enumerates trusted domains and handles trusted-domain lookups.
package trustdomain

import (
	"errors"
	"fmt"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// Searcher defines the interface for LDAP search operations.
type Searcher interface {
	Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error)
}

// Connector defines LDAP connection capabilities for trusted domain operations.
type Connector interface {
	DialAndBind(server string, useTLS bool) (*ldap.Conn, error)
	GetDomainGUID(dnsDomain string, conn *ldap.Conn, baseDN string) (string, error)
	ListSites(conn *ldap.Conn, baseDN string) ([]string, error)
}

// TrustDomain provides operations on trusted domains accessed via Kerberos credentials.
type TrustDomain struct {
	searcher  Searcher
	connector Connector
	baseDN    string
	dnsDomain string
	keytab    string
	principal string
	useTLS    bool
}

// NewTrustDomain creates a TrustDomain operations handler.
func NewTrustDomain(searcher Searcher, connector Connector, baseDN string, dnsDomain string, keytab string, principal string, useTLS bool) *TrustDomain {
	return &TrustDomain{
		searcher:  searcher,
		connector: connector,
		baseDN:    baseDN,
		dnsDomain: dnsDomain,
		keytab:    keytab,
		principal: principal,
		useTLS:    useTLS,
	}
}

// GetTrustedDomainGUID retrieves the domain GUID from a trusted domain.
// This requires valid Kerberos credentials to authenticate to the trusted domain.
func (td *TrustDomain) GetTrustedDomainGUID(trustedDNSDomain string) (string, error) {
	if trustedDNSDomain == "" {
		return "", errors.New("trusted domain DNS name is empty")
	}
	if td.keytab == "" || td.principal == "" {
		return "", errors.New("kerberos credentials are required for trusted domain lookup")
	}
	if td.dnsDomain == "" {
		return "", errors.New("joined domain DNS name is empty")
	}

	// The actual DC discovery and connection binding is delegated back to ADClient
	// via the connector interface. This keeps trust domain logic separate.
	// For now, return a placeholder error - ADClient must provide full implementation
	return "", errors.New("trusted domain operations require ADClient's connector implementation")
}

// GetTrustedDomainSites retrieves available AD sites in a trusted domain.
// This requires valid Kerberos credentials to authenticate to the trusted domain.
func (td *TrustDomain) GetTrustedDomainSites(trustedDNSDomain string) ([]string, error) {
	if trustedDNSDomain == "" {
		return nil, errors.New("domain DNS name is required")
	}
	if td.keytab == "" || td.principal == "" {
		return nil, errors.New("kerberos credentials are required for trusted domain lookup")
	}
	if td.dnsDomain == "" {
		return nil, errors.New("joined domain DNS name is empty")
	}

	// The actual DC discovery and connection binding is delegated back to ADClient
	// via the connector interface. This keeps trust domain logic separate.
	// For now, return a placeholder error - ADClient must provide full implementation
	return nil, errors.New("trusted domain operations require ADClient's connector implementation")
}

// ListTrustedDomains returns trusted domain details from the current directory.
func (td *TrustDomain) ListTrustedDomains() ([]TrustedDomainInfo, error) {
	if td.baseDN == "" {
		return nil, errors.New("base DN is not configured")
	}

	searchBase := "CN=System," + td.baseDN
	searchRequest := ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=trustedDomain)",
		[]string{"flatName", "trustPartner", "securityIdentifier", "trustType", "trustAttributes", "trustDirection", "trustState"},
		nil,
	)

	result, err := td.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("trusted domain search failed: %w", err)
	}
	if result == nil {
		return nil, &ldapattr.MappingError{Attribute: "trustedDomain", Kind: ldapattr.ErrInvalidMapping}
	}

	entries := make([]TrustedDomainInfo, 0, len(result.Entries))
	for _, entry := range result.Entries {
		if entry == nil {
			return nil, &ldapattr.MappingError{Attribute: "trustedDomain", Kind: ldapattr.ErrInvalidMapping}
		}
		domain := entry.GetEqualFoldAttributeValue("flatName")
		if domain == "" {
			continue
		}
		dnsDomain := entry.GetEqualFoldAttributeValue("trustPartner")
		sid := ldapattr.ExtractSID(entry.GetEqualFoldAttributeValue("securityIdentifier"))

		trustType := ldapattr.ParseLDAPInt(entry.GetEqualFoldAttributeValue("trustType"))
		trustAttrs := ldapattr.ParseLDAPInt(entry.GetEqualFoldAttributeValue("trustAttributes"))
		trustDir := ldapattr.ParseLDAPInt(entry.GetEqualFoldAttributeValue("trustDirection"))
		trustState := ldapattr.ParseLDAPInt(entry.GetEqualFoldAttributeValue("trustState"))

		inbound := trustDir&1 != 0
		outbound := trustDir&2 != 0
		forest := trustAttrs&(TrustAttrForestTransitive|TrustAttrWithinForest) != 0

		// Determine online status from trustState
		// If trustState is not present (returns 0), domain is considered offline
		// Otherwise, check if it's explicitly marked untrusted (0x03 = untrusted/offline)
		online := trustState != 0 && trustState != 0x03

		entries = append(entries, TrustedDomainInfo{
			Domain:    domain,
			DNSDomain: dnsDomain,
			SID:       sid,
			TrustType: FormatTrustType(trustType, forest, td.dnsDomain),
			Inbound:   inbound,
			Outbound:  outbound,
			Forest:    forest,
			Online:    online,
		})
	}

	return entries, nil
}

// Trust attribute constants for forest determination
const (
	TrustAttrForestTransitive = 0x00000008
	TrustAttrWithinForest     = 0x00000020
)

// FormatTrustType returns a human-readable trust type string.
func FormatTrustType(trustType int, forest bool, localDomain string) string {
	if forest {
		if localDomain != "" {
			return fmt.Sprintf("Routed (via %s)", localDomain)
		}
		return "Routed"
	}
	if trustType == 1 {
		return "External"
	}
	if trustType == 2 {
		return "Forest"
	}
	return "Trusted"
}

// TrustedDomainInfo represents information about a trusted domain.
type TrustedDomainInfo struct {
	Domain    string
	DNSDomain string
	SID       string
	TrustType string
	Inbound   bool
	Outbound  bool
	Forest    bool
	Online    bool
}
