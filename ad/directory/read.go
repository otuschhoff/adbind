// Package directory provides complete unique reads and typed AD Users/Groups.
// It imposes no POSIX eligibility or SID/UID mapping.
package directory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/ad/internal/krbidentity"
	"github.com/otuschhoff/adbind/ad/internal/ldapread"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/ldap/v3"
)

var (
	// ErrNotFound indicates a complete search with no matching entries.
	ErrNotFound = errors.New("directory object not found")
	// ErrAmbiguous indicates more than one matching entry.
	ErrAmbiguous = errors.New("directory result is ambiguous")
	// ErrMissingAttribute indicates an absent or empty attribute.
	ErrMissingAttribute = errors.New("directory attribute missing")
	// ErrAmbiguousAttribute indicates repeated blocks or unexpected multiple values.
	ErrAmbiguousAttribute = errors.New("directory attribute has multiple values")
	// ErrMalformed indicates invalid directory data.
	ErrMalformed = errors.New("malformed directory data")
	// ErrIncompleteAttribute indicates an optioned or ranged attribute that cannot be read as complete.
	ErrIncompleteAttribute = fmt.Errorf("%w: incomplete or ranged directory attribute", ErrMalformed)
)

// Searcher executes LDAP reads and reports errors for incomplete results.
type Searcher interface {
	Search(context.Context, *ldap.SearchRequest) ([]adldap.Entry, error)
}

// Querier executes SDK-owned LDAP reads without exposing go-ldap types.
// adclient.Client, adclient.RaceClient, adclient.SearchView, and adldap.Client
// all satisfy Querier.
type Querier interface {
	Query(context.Context, adldap.SearchRequest) ([]adldap.Entry, error)
}

// Selector is a validated directory lookup filter; its zero value is invalid.
type Selector struct{ filter string }

// UserBySAM selects person objects of class user by SAM account name.
func UserBySAM(name string) (Selector, error) {
	return accountSelector(name, "(&(objectCategory=person)(objectClass=user)")
}

// GroupBySAM selects group objects by SAM account name.
func GroupBySAM(name string) (Selector, error) {
	return accountSelector(name, "(&(objectClass=group)")
}

// UserByPrincipal matches a fully qualified principal through UPN and SAM, or
// UPN and SPN for service-style names. It validates the realm without changing
// either filter value, and restricts matching to objectClass=user. Principal
// must contain exactly one @ and nonempty name/realm, at most 1024 UTF-8 bytes;
// realm is required, case-insensitively matching, and at most 254 bytes.
// Kerberos identity constraints and control-character validation apply. This
// constructs a lookup, not proof that the supplied principal is authenticated.
func UserByPrincipal(principal, realm string) (Selector, error) {
	if len(principal) > 1024 || realm == "" || len(realm) > 254 || strings.Count(principal, "@") != 1 || !utf8.ValidString(principal) ||
		!utf8.ValidString(realm) || strings.ContainsFunc(principal, unicode.IsControl) {
		return Selector{}, errors.New("bounded fully qualified user principal and matching realm required")
	}
	name, _, err := krbidentity.Normalize(principal, realm)
	if err != nil {
		return Selector{}, err //nolint:wrapcheck // Preserve the original Kerberos identity validation error.
	}
	attribute := schema.AttrSAMAccountName
	if strings.Contains(name, "/") {
		attribute = "servicePrincipalName"
	}
	return Selector{filter: "(&(objectClass=user)(|(userPrincipalName=" + ldap.EscapeFilter(principal) +
		")(" + attribute + "=" + ldap.EscapeFilter(name) + ")))"}, nil
}

func accountSelector(name, prefix string) (Selector, error) {
	if name == "" || len(name) > 1024 || strings.ContainsRune(name, 0) {
		return Selector{}, errors.New("bounded account name required")
	}
	return Selector{filter: prefix + "(" + schema.AttrSAMAccountName + "=" + ldap.EscapeFilter(name) + "))"}, nil
}

// FindUnique reads within an explicit subtree and returns a caller-owned
// snapshot only when the search succeeds and returns exactly one valid entry.
func FindUnique(ctx context.Context, searcher Searcher, base string, selector Selector, attributes []string) (*adldap.Entry, error) {
	if err := validateUniqueRead(ctx, searcher == nil, base, selector, attributes, searcher); err != nil {
		return nil, err
	}
	request := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, uniqueSearchSizeLimit, 0, false, selector.filter, append([]string(nil), attributes...), nil)
	entries, err := searcher.Search(ctx, request)
	if err != nil {
		// A size-limit or incomplete search is never a confirmed unique result.
		return nil, err //nolint:wrapcheck // Preserve the searcher's result code and error identity.
	}
	return uniqueEntry(entries)
}

// FindUniqueQuery reads within an explicit subtree using a go-ldap-free
// [Querier] and returns a caller-owned snapshot only when the search succeeds
// and returns exactly one valid entry.
func FindUniqueQuery(ctx context.Context, querier Querier, base string, selector Selector, attributes []string) (*adldap.Entry, error) {
	if err := validateUniqueRead(ctx, querier == nil, base, selector, attributes, querier); err != nil {
		return nil, err
	}
	request := adldap.SearchRequest{
		BaseDN:       base,
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       selector.filter,
		Attributes:   append([]string(nil), attributes...),
	}
	entries, err := querier.Query(ctx, request)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the querier's result code and error identity.
	}
	return uniqueEntry(entries)
}

func validateUniqueRead(ctx context.Context, nilReader bool, base string, selector Selector, attributes []string, profileSource any) error {
	if ctx == nil || nilReader || base == "" || selector.filter == "" {
		return errors.New("explicit bounded unique-read inputs required")
	}
	limit := ldapread.ProjectionLimit(ctx)
	if !ldapread.HasProfile(ctx) {
		if provider, ok := profileSource.(interface{ ReadProfile() adldap.ReadProfile }); ok {
			limit = provider.ReadProfile().MaxAttributes
		}
	}
	if len(attributes) > limit {
		return errors.New("explicit bounded unique-read inputs required")
	}
	if _, err := ldap.ParseDN(base); err != nil {
		return fmt.Errorf("invalid directory base: %w", err)
	}
	for _, name := range attributes {
		if name == "" || len(name) > 256 || strings.ContainsAny(name, "\x00\r\n ()") {
			return errors.New("invalid LDAP attribute selector")
		}
	}
	return nil
}

func uniqueEntry(entries []adldap.Entry) (*adldap.Entry, error) {
	switch len(entries) {
	case 0:
		return nil, ErrNotFound
	case 1:
	default:
		return nil, ErrAmbiguous
	}
	entry := entries[0]
	if entry.DN == "" {
		return nil, ErrMalformed
	}
	if _, err := ldap.ParseDN(entry.DN); err != nil {
		return nil, errors.Join(ErrMalformed, err)
	}
	return ownedEntry(entry), nil
}

func ownedEntry(entry adldap.Entry) *adldap.Entry {
	snapshot := adldap.Entry{DN: entry.DN, Attributes: make([]adldap.Attribute, len(entry.Attributes))}
	for index, attribute := range entry.Attributes {
		values := make([][]byte, len(attribute.Values))
		for position, value := range attribute.Values {
			values[position] = append([]byte(nil), value...)
		}
		snapshot.Attributes[index] = adldap.Attribute{Name: attribute.Name, Values: values}
	}
	return &snapshot
}

// SingleValue refuses absent, repeated, ranged/optioned or multi-valued data.
// It is schema-neutral; CanonicalMail applies the explicit AD mailbox policy.
func SingleValue(entry *adldap.Entry, name string) (string, error) {
	if entry == nil || name == "" {
		return "", ErrMalformed
	}
	values, err := attributeValues(entry, name)
	if err != nil {
		return "", err
	}
	if len(values) == 0 || len(values) == 1 && values[0] == "" {
		return "", ErrMissingAttribute
	}
	if len(values) != 1 {
		return "", ErrAmbiguousAttribute
	}
	return values[0], nil
}

// Values returns all string values of the named attribute using case-insensitive
// attribute name matching. It refuses optioned/ranged attributes with
// [ErrIncompleteAttribute], duplicate attribute blocks with
// [ErrAmbiguousAttribute], absent or empty attributes with
// [ErrMissingAttribute], and values containing invalid UTF-8, NUL, CR, or LF
// with [ErrMalformed]. Returned slices are caller-owned copies.
func Values(entry *adldap.Entry, name string) ([]string, error) {
	if entry == nil || name == "" {
		return nil, ErrMalformed
	}
	values, err := attributeValues(entry, name)
	if err != nil {
		return nil, err
	}
	if len(values) == 0 {
		return nil, ErrMissingAttribute
	}
	for _, value := range values {
		if !utf8.ValidString(value) || strings.ContainsAny(value, "\x00\r\n") {
			return nil, ErrMalformed
		}
	}
	return values, nil
}

// HasObjectClass reports whether entry contains class in its objectClass
// attribute (case-insensitively). It applies the same strict validation as
// [Values], returning (false, nil) when objectClass is absent or does not
// contain class.
func HasObjectClass(entry *adldap.Entry, class string) (bool, error) {
	if entry == nil || class == "" {
		return false, ErrMalformed
	}
	classes, err := Values(entry, schema.AttrObjectClass)
	if errors.Is(err, ErrMissingAttribute) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, value := range classes {
		if strings.EqualFold(value, class) {
			return true, nil
		}
	}
	return false, nil
}

// RootDSE returns the complete, unique root metadata entry without guessing a
// naming context from a realm. No referrals or POSIX attributes are required.
func RootDSE(ctx context.Context, searcher Searcher) (*adldap.Entry, error) {
	if ctx == nil || searcher == nil {
		return nil, errors.New("directory metadata inputs required")
	}
	entries, err := searcher.Search(ctx, rootDSERequest())
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the searcher's result code and error identity.
	}
	if len(entries) != 1 || entries[0].DN != "" {
		return nil, ErrMalformed
	}
	return ownedEntry(entries[0]), nil
}

// RootDSEQuery returns the complete, unique root metadata entry using a
// go-ldap-free [Querier].
func RootDSEQuery(ctx context.Context, querier Querier) (*adldap.Entry, error) {
	if ctx == nil || querier == nil {
		return nil, errors.New("directory metadata inputs required")
	}
	entries, err := querier.Query(ctx, rootDSEQueryRequest())
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the querier's result code and error identity.
	}
	if len(entries) != 1 || entries[0].DN != "" {
		return nil, ErrMalformed
	}
	return ownedEntry(entries[0]), nil
}

func rootDSEAttributes() []string {
	return []string{
		schema.RootDSEDefaultNamingContext,
		schema.RootDSEConfigurationNamingContext,
		schema.RootDSERootDomainNamingContext,
		schema.RootDSESchemaNamingContext,
		schema.RootDSEDNSHostName,
		schema.RootDSEServerName,
		schema.RootDSEDomainFunctionality,
		schema.RootDSEForestFunctionality,
		schema.RootDSEDomainControllerFunctionality,
		schema.RootDSEIsGlobalCatalogReady,
		schema.RootDSESupportedControl,
	}
}

func rootDSERequest() *ldap.SearchRequest {
	const sizeLimit = 2
	return ldap.NewSearchRequest(
		"", ldap.ScopeBaseObject, ldap.NeverDerefAliases, sizeLimit, 0, false, "(objectClass=*)",
		rootDSEAttributes(), nil,
	)
}

func rootDSEQueryRequest() adldap.SearchRequest {
	const sizeLimit = 2
	return adldap.SearchRequest{
		BaseDN:       "",
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    sizeLimit,
		Filter:       "(objectClass=*)",
		Attributes:   rootDSEAttributes(),
	}
}
