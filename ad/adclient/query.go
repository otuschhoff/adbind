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
	ResultNoSuchAttribute              = adldap.ResultNoSuchAttribute
	ResultAttributeOrValueExists       = adldap.ResultAttributeOrValueExists
	ResultNoSuchObject                 = adldap.ResultNoSuchObject
	ResultInvalidDNSyntax              = adldap.ResultInvalidDNSyntax
	ResultInvalidCredentials           = adldap.ResultInvalidCredentials
	ResultInsufficientAccessRights     = adldap.ResultInsufficientAccessRights
	ResultBusy                         = adldap.ResultBusy
	ResultUnavailable                  = adldap.ResultUnavailable
	ResultUnwillingToPerform           = adldap.ResultUnwillingToPerform
	ResultEntryAlreadyExists           = adldap.ResultEntryAlreadyExists
	ResultAssertionFailed              = adldap.ResultAssertionFailed
)

// Active Directory and RFC 4528 LDAP request control OIDs.
const (
	ControlOIDShowDeleted = adldap.ControlOIDShowDeleted
	ControlOIDSDFlags     = adldap.ControlOIDSDFlags
	ControlOIDAssertion   = adldap.ControlOIDAssertion
)

// ShowDeletedControl returns a critical LDAP_SERVER_SHOW_DELETED_OID control.
func ShowDeletedControl() SearchControl { return adldap.ShowDeletedControl() }

// SDFlagsControl returns a critical LDAP_SERVER_SD_FLAGS_OID control.
func SDFlagsControl(flags int32) SearchControl { return adldap.SDFlagsControl(flags) }

// DecodeSDFlagsControl decodes the flags integer from an SD flags control.
func DecodeSDFlagsControl(control SearchControl) (int32, bool) {
	return adldap.DecodeSDFlagsControl(control)
}

// EncodeObjectVersionAssertion returns the BER-encoded RFC 4511 filter
// (&(objectGUID=<16-byte raw>)(uSNChanged=<usn>)) for an RFC 4528 assertion.
func EncodeObjectVersionAssertion(objectGUID []byte, usnChanged string) ([]byte, error) {
	return adldap.EncodeObjectVersionAssertion(objectGUID, usnChanged) //nolint:wrapcheck // Preserve the LDAP helper's diagnostic.
}

// ObjectVersionAssertionControl returns a critical RFC 4528 Assertion Control
// matching objectGUID and uSNChanged.
func ObjectVersionAssertionControl(objectGUID []byte, usnChanged string) (SearchControl, error) {
	return adldap.ObjectVersionAssertionControl(objectGUID, usnChanged) //nolint:wrapcheck // Preserve the LDAP helper's diagnostic.
}

// ToMutationControl converts a SearchControl into a MutationControl for use in
// MutationRequest.Controls (for example, attaching SDFlagsControl or
// ObjectVersionAssertionControl to a write).
func ToMutationControl(control SearchControl) MutationControl {
	return adldap.ToMutationControl(control)
}

// ParseDN parses an LDAP distinguished name, including the empty root DN.
func ParseDN(raw string) (*DN, error) {
	return adldap.ParseDN(raw) //nolint:wrapcheck // Preserve the LDAP helper's diagnostic.
}

// DomainBaseDNString converts a DNS domain (e.g. "example.com") to
// "DC=example,DC=com".
func DomainBaseDNString(dnsDomain string) (string, error) {
	return adldap.DomainBaseDNString(dnsDomain) //nolint:wrapcheck // Preserve the LDAP helper's diagnostic.
}

// ParseDomainBaseDN converts a DNS domain to a parsed base DN.
func ParseDomainBaseDN(dnsDomain string) (*DN, error) {
	return adldap.ParseDomainBaseDN(dnsDomain) //nolint:wrapcheck // Preserve the LDAP helper's diagnostic.
}

// ParentDN parses dn and returns its parent DN string, or ("", nil) when dn
// has at most one RDN.
func ParentDN(dn string) (string, error) {
	return adldap.ParentDN(dn) //nolint:wrapcheck // Preserve the LDAP helper's diagnostic.
}

// EscapeDNValue escapes an attribute value according to RFC 4514 §2.4.
func EscapeDNValue(value string) string { return adldap.EscapeDNValue(value) }

// FormatRDNs formats a slice of RDNs as an RFC 4514 DN string.
func FormatRDNs(rdns []RelativeDN) string { return adldap.FormatRDNs(rdns) }

// Active Directory extensible LDAP matching rule OIDs.
const (
	MatchingRuleBitAnd  = adldap.MatchingRuleBitAnd
	MatchingRuleBitOr   = adldap.MatchingRuleBitOr
	MatchingRuleInChain = adldap.MatchingRuleInChain
)

// EscapeFilter escapes an assertion value, not an attribute name or full filter.
func EscapeFilter(value string) string { return adldap.EscapeFilter(value) }

// EscapeBinaryFilter hex-escapes every byte of raw as "\xx" for binary LDAP
// filter assertions (such as objectGUID and objectSid).
func EscapeBinaryFilter(raw []byte) string { return adldap.EscapeBinaryFilter(raw) }

// ValidateFilter checks LDAP search filter syntax without contacting a server.
func ValidateFilter(filter string) error {
	return adldap.ValidateFilter(filter) //nolint:wrapcheck // Preserve the LDAP helper's diagnostic.
}

// NewResultError constructs an LDAP protocol result error for testing or
// synthetic error paths without importing go-ldap directly.
func NewResultError(code uint16, err error) error {
	return adldap.NewResultError(code, err) //nolint:wrapcheck // Preserve the LDAP result error identity.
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
	if client == nil {
		return nil, EndpointProvenance{}, ErrClosed
	}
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
	if racer == nil {
		return nil, EndpointProvenance{}, ErrClosed
	}
	return runQuery(ctx, racer, request, options)
}

// Query runs an SDK-owned search with the view's policy.
func (view *SearchView) Query(ctx context.Context, request SearchRequest) ([]Entry, error) {
	rows, _, err := view.QueryWithProvenance(ctx, request)
	return rows, err
}

// QueryWithProvenance runs an SDK-owned search with the view's policy and returns endpoint evidence.
func (view *SearchView) QueryWithProvenance(ctx context.Context, request SearchRequest) ([]Entry, EndpointProvenance, error) {
	if view == nil || view.client == nil {
		return nil, EndpointProvenance{}, ErrClosed
	}
	return runQuery(ctx, view.client, request, view.options)
}

func runQuery(ctx context.Context, owner searchOwner, request SearchRequest, options SearchOptions) ([]Entry, EndpointProvenance, error) {
	wire, err := ldapread.WireSearchRequest(request)
	if err != nil {
		return nil, EndpointProvenance{}, errors.Join(ErrSearchPolicy, err)
	}
	return owner.SearchWithProvenance(ctx, wire, options) //nolint:wrapcheck // Preserve the owner's exact search error.
}
