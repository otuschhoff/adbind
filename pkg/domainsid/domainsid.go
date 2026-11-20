// Package domainsid provides domain and computer SID queries against Active Directory.
package domainsid

import (
	"fmt"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// Searcher interface abstracts LDAP search operations for dependency injection.
type Searcher interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
}

// DomainSID handles domain and computer SID queries.
type DomainSID struct {
	conn   Searcher
	baseDN string
}

// NewDomainSID creates a new DomainSID instance.
func NewDomainSID(conn Searcher, baseDN string) *DomainSID {
	return &DomainSID{
		conn:   conn,
		baseDN: baseDN,
	}
}

// GetDomainSID retrieves the domain SID from the base DN entry's objectSid attribute.
// The domain SID is obtained by querying the base DN (typically DC=example,DC=com)
// for its objectSid attribute. The domain SID is used as a base for deriving
// RID-based UIDs/GIDs or for other domain-wide operations.
func (ds *DomainSID) GetDomainSID() (string, error) {
	if ds.baseDN == "" {
		return "", fmt.Errorf("base DN is not configured")
	}

	searchRequest := ldap.NewSearchRequest(
		ds.baseDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=*)",
		[]string{"objectSid"},
		nil,
	)

	result, err := ds.conn.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("domain SID search failed: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(result, "objectSid")
	if err != nil {
		return "", err
	}
	raw, err := ldapattr.SingleAttribute(entry, "objectSid")
	if err != nil {
		return "", err
	}
	sid := ldapattr.ExtractSID(raw)
	if sid == "" {
		return "", fmt.Errorf("domain SID is empty")
	}

	return sid, nil
}

// GetComputerSID retrieves the SID for a computer account by hostname.
// The computer account is searched using the sAMAccountName format of hostname$.
// For example, hostname "dc01" maps to sAMAccountName "dc01$".
// The returned SID can be used to identify the computer in domain operations.
func (ds *DomainSID) GetComputerSID(hostname string) (string, error) {
	if ds.baseDN == "" {
		return "", fmt.Errorf("base DN is not configured")
	}
	if hostname == "" {
		return "", fmt.Errorf("hostname is empty")
	}

	account := strings.ToUpper(hostname) + "$"
	filter := fmt.Sprintf("(&(objectClass=computer)(sAMAccountName=%s))", ldap.EscapeFilter(account))
	searchRequest := ldap.NewSearchRequest(
		ds.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"objectSid"},
		nil,
	)

	result, err := ds.conn.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("computer SID search failed: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(result, "objectSid")
	if err != nil {
		return "", err
	}
	raw, err := ldapattr.SingleAttribute(entry, "objectSid")
	if err != nil {
		return "", err
	}
	sid := ldapattr.ExtractSID(raw)
	if sid == "" {
		return "", fmt.Errorf("computer SID is empty")
	}

	return sid, nil
}
