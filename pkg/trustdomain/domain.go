// Package trustdomain enumerates trusted domains and handles trusted-domain lookups.
package trustdomain

import (
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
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
	if td == nil {
		return "", errors.New("trusted domain handler is not configured")
	}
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
	if td == nil {
		return nil, errors.New("trusted domain handler is not configured")
	}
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
	if td == nil || td.searcher == nil {
		return nil, errors.New("trusted domain searcher is not configured")
	}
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
		info, ok, err := td.decodeTrustedDomainEntry(entry)
		if err != nil {
			return nil, err
		}
		if ok {
			entries = append(entries, info)
		}
	}

	return entries, nil
}

func (td *TrustDomain) decodeTrustedDomainEntry(entry *ldap.Entry) (TrustedDomainInfo, bool, error) {
	if entry == nil {
		return TrustedDomainInfo{}, false, &ldapattr.MappingError{Attribute: "trustedDomain", Kind: ldapattr.ErrInvalidMapping}
	}
	domain := entry.GetEqualFoldAttributeValue("flatName")
	if domain == "" {
		return TrustedDomainInfo{}, false, nil
	}
	trustType := ldapattr.ParseLDAPInt(entry.GetEqualFoldAttributeValue("trustType"))
	trustAttrs := ldapattr.ParseLDAPInt(entry.GetEqualFoldAttributeValue("trustAttributes"))
	trustDir := ldapattr.ParseLDAPInt(entry.GetEqualFoldAttributeValue("trustDirection"))
	trustState := ldapattr.ParseLDAPInt(entry.GetEqualFoldAttributeValue("trustState"))
	forest := trustAttrs&(TrustAttrForestTransitive|TrustAttrWithinForest) != 0

	return TrustedDomainInfo{
		Domain:    domain,
		DNSDomain: entry.GetEqualFoldAttributeValue("trustPartner"),
		SID:       ldapattr.ExtractSID(entry.GetEqualFoldAttributeValue("securityIdentifier")),
		TrustType: FormatTrustType(trustType, forest, td.dnsDomain),
		Inbound:   trustDir&trustDirInbound != 0,
		Outbound:  trustDir&trustDirOutbound != 0,
		Forest:    forest,
		Online:    trustState != 0 && trustState != trustStateOffline,
	}, true, nil
}

// Trust attribute constants for forest determination.
const (
	TrustAttrForestTransitive = 0x00000008
	TrustAttrWithinForest     = 0x00000020

	trustDirInbound    = 1
	trustDirOutbound   = 2
	trustStateOffline  = 0x03
	trustTypeDownlevel = 1
	trustTypeUplevel   = 2
)

// FormatTrustType returns a human-readable trust type string.
func FormatTrustType(trustType int, forest bool, localDomain string) string {
	if forest {
		if localDomain != "" {
			return fmt.Sprintf("Routed (via %s)", localDomain)
		}
		return "Routed"
	}
	if trustType == trustTypeDownlevel {
		return "External"
	}
	if trustType == trustTypeUplevel {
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
