package adclient

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/internal/ldapread"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ldap/v3"
)

// Errors returned for search requests or responses rejected by read policy.
var (
	ErrSearchPolicy               = errors.New("invalid AD search policy")
	ErrReferralRejected           = adldap.ErrReferralRejected
	ErrUnsupportedResponseControl = adldap.ErrUnsupportedResponseControl
	// ErrPermissionRejected reports a complete LDAP insufficient-access reply
	// whose protected session was explicitly retained for caller-owned fallback.
	ErrPermissionRejected = ldapread.ErrPermissionRejected
)

const domainScopeOID = "1.2.840.113556.1.4.1339"

// SearchOptions applies to one search, not to the shared client.
type SearchOptions struct {
	// SingleNamingContext requires the server to confine the search to the
	// naming context containing its explicit base and suppress referrals.
	// It is not referral chasing or a forest-wide lookup. Raw searches require
	// a nonempty base; unique lookups obtain an unscoped RootDSE first if needed.
	SingleNamingContext bool
}

type searchOwner interface {
	SearchWithOptions(context.Context, *ldap.SearchRequest, SearchOptions) ([]Entry, error)
	SearchWithProvenance(context.Context, *ldap.SearchRequest, SearchOptions) ([]Entry, EndpointProvenance, error)
	findUnique(context.Context, directory.Selector, []string, SearchOptions) (*Entry, error)
	findUniqueWithProvenance(context.Context, directory.Selector, []string, SearchOptions) (*Entry, EndpointProvenance, error)
	ReadProfile() ReadProfile
}

// SearchView is an immutable borrowed view of a Client or RaceClient with copied per-search
// options. It implements directory.Searcher and directory.UniqueFinder.
// Close the originating Client or RaceClient, not this view; its lifecycle and
// hooks remain authoritative.
type SearchView struct {
	client  searchOwner
	options SearchOptions
}

// WithSearchOptions returns a borrowed view with the supplied per-search policy.
func (client *Client) WithSearchOptions(options SearchOptions) *SearchView {
	return &SearchView{client: client, options: options}
}

// Search runs a raw search with the view's policy.
func (view *SearchView) Search(ctx context.Context, request *ldap.SearchRequest) ([]Entry, error) {
	if view == nil || view.client == nil {
		return nil, ErrClosed
	}
	return view.client.SearchWithOptions(ctx, request, view.options) //nolint:wrapcheck // A borrowed view preserves the owner's exact error.
}

// SearchWithProvenance also reports the endpoint that served the search.
func (view *SearchView) SearchWithProvenance(ctx context.Context, request *ldap.SearchRequest) ([]Entry, EndpointProvenance, error) {
	if view == nil || view.client == nil {
		return nil, EndpointProvenance{}, ErrClosed
	}
	return view.client.SearchWithProvenance(ctx, request, view.options) //nolint:wrapcheck // A borrowed view preserves the owner's exact error.
}

// FindUnique looks up exactly one entry under the view's policy.
func (view *SearchView) FindUnique(ctx context.Context, selector directory.Selector, attributes []string) (*Entry, error) {
	if view == nil || view.client == nil {
		return nil, ErrClosed
	}
	return view.client.findUnique(ctx, selector, attributes, view.options)
}

// FindUniqueWithProvenance also reports the endpoint used for the lookup.
func (view *SearchView) FindUniqueWithProvenance(ctx context.Context, selector directory.Selector, attributes []string) (*Entry, EndpointProvenance, error) {
	if view == nil || view.client == nil {
		return nil, EndpointProvenance{}, ErrClosed
	}
	return view.client.findUniqueWithProvenance(ctx, selector, attributes, view.options)
}

// Users returns user lookups that use the view's policy.
func (view *SearchView) Users() *directory.Users { return directory.NewUsers(view) }

// Groups returns group lookups that use the view's policy.
func (view *SearchView) Groups() *directory.Groups { return directory.NewGroups(view) }

// ReadProfile reports the originating client's read limits and paging policy.
func (view *SearchView) ReadProfile() ReadProfile {
	if view == nil || view.client == nil {
		return DefaultReadProfile()
	}
	return view.client.ReadProfile()
}

type policySearcher struct {
	search  directory.Searcher
	options SearchOptions
}

func (search policySearcher) Search(ctx context.Context, request *ldap.SearchRequest) ([]adldap.Entry, error) {
	private, err := searchRequest(request, search.options)
	if err != nil {
		return nil, err
	}
	return search.search.Search(ctx, private) //nolint:wrapcheck // Policy validation does not change the underlying search error.
}

func searchRequest(request *ldap.SearchRequest, options SearchOptions) (*ldap.SearchRequest, error) {
	if request == nil {
		return nil, errors.New("explicit LDAP search request required")
	}
	private := *request
	private.Attributes = slices.Clone(request.Attributes)
	private.Controls = make([]ldap.Control, 0, len(request.Controls)+1)
	found := false
	for _, control := range request.Controls {
		if !isExplicitSearchControl(control) {
			return nil, errors.New("explicit non-paging LDAP controls required; paging is managed internally")
		}
		if options.SingleNamingContext && control.GetControlType() == domainScopeOID {
			equivalent, ok := control.(*ldap.ControlString)
			if found || !ok || !equivalent.Criticality || equivalent.ControlValue != "" {
				return nil, fmt.Errorf("%w: domain-scope control must be unique, critical and value-less", ErrSearchPolicy)
			}
			found = true
			continue
		}
		private.Controls = append(private.Controls, control)
	}
	if options.SingleNamingContext {
		if err := validateSingleNamingContext(request); err != nil {
			return nil, err
		}
		private.Controls = append(private.Controls, ldap.NewControlString(domainScopeOID, true, ""))
	}
	return &private, nil
}

func isExplicitSearchControl(control ldap.Control) bool {
	if control == nil {
		return false
	}
	value := reflect.ValueOf(control)
	if value.Kind() == reflect.Pointer && value.IsNil() {
		return false
	}
	return control.GetControlType() != ldap.ControlTypePaging
}

func validateSingleNamingContext(request *ldap.SearchRequest) error {
	if request.BaseDN == "" {
		return fmt.Errorf("%w: single naming context requires an explicit nonempty search base", ErrSearchPolicy)
	}
	if _, err := ldap.ParseDN(request.BaseDN); err != nil {
		return fmt.Errorf("%w: single naming context requires a valid search base", ErrSearchPolicy)
	}
	switch request.Scope {
	case ldap.ScopeBaseObject, ldap.ScopeSingleLevel, ldap.ScopeWholeSubtree:
		return nil
	default:
		return fmt.Errorf("%w: unsupported single-naming-context search scope", ErrSearchPolicy)
	}
}
