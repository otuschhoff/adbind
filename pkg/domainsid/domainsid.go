// Package domainsid provides domain and computer SID queries against Active Directory.
package domainsid

import (
	"errors"
	"fmt"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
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
	if ds == nil || ds.conn == nil {
		return "", errors.New("domain SID searcher is not configured")
	}
	if ds.baseDN == "" {
		return "", errors.New("base DN is not configured")
	}

	searchRequest := ldap.NewSearchRequest(
		ds.baseDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=*)",
		[]string{schema.AttrObjectSID},
		nil,
	)

	result, err := ds.conn.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("domain SID search failed: %w", err)
	}
	sid, err := sidFromResult(result)
	if err != nil {
		return "", err
	}
	if sid == "" {
		return "", errors.New("domain SID is empty")
	}

	return sid, nil
}

// GetComputerSID retrieves the SID for a computer account by hostname.
// The computer account is searched using the sAMAccountName format of hostname$.
// For example, hostname "dc01" maps to sAMAccountName "dc01$".
// The returned SID can be used to identify the computer in domain operations.
func (ds *DomainSID) GetComputerSID(hostname string) (string, error) {
	if ds == nil || ds.conn == nil {
		return "", errors.New("domain SID searcher is not configured")
	}
	if ds.baseDN == "" {
		return "", errors.New("base DN is not configured")
	}
	if hostname == "" {
		return "", errors.New("hostname is empty")
	}

	account := strings.ToUpper(hostname) + "$"
	filter := fmt.Sprintf("(&(%s=computer)(%s=%s))", schema.AttrObjectClass, schema.AttrSAMAccountName, adldap.EscapeFilter(account))
	searchRequest := ldap.NewSearchRequest(
		ds.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{schema.AttrObjectSID},
		nil,
	)

	result, err := ds.conn.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("computer SID search failed: %w", err)
	}
	sid, err := sidFromResult(result)
	if err != nil {
		return "", err
	}
	if sid == "" {
		return "", errors.New("computer SID is empty")
	}

	return sid, nil
}

func sidFromResult(result *ldap.SearchResult) (string, error) {
	entry, err := ldapattr.EntryFromResult(result, schema.AttrObjectSID)
	if err != nil {
		return "", err //nolint:wrapcheck // Preserve the LDAP mapping error as returned, including referral context.
	}
	raw, err := ldapattr.SingleAttribute(entry, schema.AttrObjectSID)
	if err != nil {
		return "", err //nolint:wrapcheck // Preserve the original *ldapattr.MappingError for the SID query caller.
	}
	return ldapattr.ExtractSID(raw), nil
}
