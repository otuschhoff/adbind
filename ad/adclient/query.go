package adclient

import (
	"context"
	"errors"

	"github.com/otuschhoff/adbind/ad/internal/ldapread"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

type (
	// SearchRequest describes an LDAP search, with SDK-managed paging.
	SearchRequest = adldap.SearchRequest
	// SearchScope selects which entries relative to the base DN can match.
	SearchScope = adldap.SearchScope
	// DerefAliases specifies when the server may dereference LDAP aliases.
	DerefAliases = adldap.DerefAliases
	// SearchControl carries a critical or noncritical LDAP request control.
	SearchControl = adldap.SearchControl
	// DN is a parsed LDAP distinguished name.
	DN = adldap.DN
	// RelativeDN contains the attribute/value pairs in one DN component.
	RelativeDN = adldap.RelativeDN
	// DNAttribute is one decoded attribute type and value in an RDN.
	DNAttribute = adldap.DNAttribute
)

// LDAP search scopes and alias policies.
const (
	ScopeBaseObject     = adldap.ScopeBaseObject
	ScopeSingleLevel    = adldap.ScopeSingleLevel
	ScopeWholeSubtree   = adldap.ScopeWholeSubtree
	NeverDerefAliases   = adldap.NeverDerefAliases
	DerefInSearching    = adldap.DerefInSearching
	DerefFindingBaseObj = adldap.DerefFindingBaseObj
	DerefAlways         = adldap.DerefAlways
)

// Common LDAP protocol result codes.
const (
	ResultTimeLimitExceeded            = adldap.ResultTimeLimitExceeded
	ResultSizeLimitExceeded            = adldap.ResultSizeLimitExceeded
	ResultReferral                     = adldap.ResultReferral
	ResultUnavailableCriticalExtension = adldap.ResultUnavailableCriticalExtension
	ResultNoSuchObject                 = adldap.ResultNoSuchObject
	ResultInvalidDNSyntax              = adldap.ResultInvalidDNSyntax
	ResultInvalidCredentials           = adldap.ResultInvalidCredentials
	ResultInsufficientAccessRights     = adldap.ResultInsufficientAccessRights
	ResultBusy                         = adldap.ResultBusy
	ResultUnavailable                  = adldap.ResultUnavailable
	ResultUnwillingToPerform           = adldap.ResultUnwillingToPerform
	ResultEntryAlreadyExists           = adldap.ResultEntryAlreadyExists
)

// ParseDN parses an LDAP distinguished name, including the empty root DN.
func ParseDN(raw string) (*DN, error) {
	return adldap.ParseDN(raw) //nolint:wrapcheck // Preserve the LDAP helper's diagnostic.
}

// EscapeFilter escapes an assertion value, not an attribute name or full filter.
func EscapeFilter(value string) string { return adldap.EscapeFilter(value) }

// ValidateFilter checks LDAP search filter syntax without contacting a server.
func ValidateFilter(filter string) error {
	return adldap.ValidateFilter(filter) //nolint:wrapcheck // Preserve the LDAP helper's diagnostic.
}

// ResultCode returns the first LDAP result code in a wrapped or joined error.
func ResultCode(err error) (uint16, bool) { return adldap.ResultCode(err) }

// IsResultCode reports whether any LDAP result code in err matches code.
func IsResultCode(err error, code uint16) bool { return adldap.IsResultCode(err, code) }

// Query runs an SDK-owned search with the default per-search policy.
func (client *Client) Query(ctx context.Context, request SearchRequest) ([]Entry, error) {
	return client.QueryWithOptions(ctx, request, SearchOptions{})
}

// QueryWithOptions applies the given policy to an SDK-owned search.
func (client *Client) QueryWithOptions(ctx context.Context, request SearchRequest, options SearchOptions) ([]Entry, error) {
	rows, _, err := client.QueryWithProvenance(ctx, request, options)
	return rows, err
}

// QueryWithProvenance runs an SDK-owned search and returns endpoint evidence.
func (client *Client) QueryWithProvenance(ctx context.Context, request SearchRequest, options SearchOptions) ([]Entry, EndpointProvenance, error) {
	return runQuery(ctx, client, request, options)
}

// Query runs an SDK-owned search with the default per-search policy.
func (racer *RaceClient) Query(ctx context.Context, request SearchRequest) ([]Entry, error) {
	return racer.QueryWithOptions(ctx, request, SearchOptions{})
}

// QueryWithOptions applies the given policy to an SDK-owned racing search.
func (racer *RaceClient) QueryWithOptions(ctx context.Context, request SearchRequest, options SearchOptions) ([]Entry, error) {
	rows, _, err := racer.QueryWithProvenance(ctx, request, options)
	return rows, err
}

// QueryWithProvenance runs an SDK-owned racing search and returns endpoint evidence.
func (racer *RaceClient) QueryWithProvenance(ctx context.Context, request SearchRequest, options SearchOptions) ([]Entry, EndpointProvenance, error) {
	return runQuery(ctx, racer, request, options)
}

// Query runs an SDK-owned search with the view's policy.
func (view *SearchView) Query(ctx context.Context, request SearchRequest) ([]Entry, error) {
	rows, _, err := view.QueryWithProvenance(ctx, request)
	return rows, err
}

// QueryWithProvenance runs an SDK-owned search with the view's policy and returns endpoint evidence.
func (view *SearchView) QueryWithProvenance(ctx context.Context, request SearchRequest) ([]Entry, EndpointProvenance, error) {
	return runQuery(ctx, view.client, request, view.options)
}

func runQuery(ctx context.Context, owner searchOwner, request SearchRequest, options SearchOptions) ([]Entry, EndpointProvenance, error) {
	wire, err := ldapread.WireSearchRequest(request)
	if err != nil {
		return nil, EndpointProvenance{}, errors.Join(ErrSearchPolicy, err)
	}
	return owner.SearchWithProvenance(ctx, wire, options) //nolint:wrapcheck // Preserve the owner's exact search error.
}
