package directory_test

import (
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

type funcQuerier func(context.Context, adldap.SearchRequest) ([]adldap.Entry, error)

func (f funcQuerier) Query(ctx context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
	return f(ctx, req)
}

func TestFindUniqueQueryAndRootDSEQuery(t *testing.T) {
	t.Parallel()

	// Compile-time check: *adldap.Client implements directory.Querier.
	var _ directory.Querier = (*adldap.Client)(nil)

	t.Run("FindUniqueQuery", func(t *testing.T) {
		t.Parallel()
		sel, err := directory.UserBySAM("alice")
		if err != nil {
			t.Fatal(err)
		}
		var captured adldap.SearchRequest
		q := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			captured = req
			return []adldap.Entry{{
				DN: "CN=Alice,OU=Users,DC=example,DC=test",
				Attributes: []adldap.Attribute{
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
				},
			}}, nil
		})
		entry, err := directory.FindUniqueQuery(t.Context(), q, "DC=example,DC=test", sel, []string{schema.AttrSAMAccountName})
		if err != nil || entry.DN != "CN=Alice,OU=Users,DC=example,DC=test" {
			t.Fatalf("FindUniqueQuery = (%+v, %v)", entry, err)
		}
		if captured.Scope != adldap.ScopeWholeSubtree || captured.SizeLimit != 2 || captured.BaseDN != "DC=example,DC=test" {
			t.Fatalf("unexpected query request: %+v", captured)
		}

		// Not found and ambiguous errors.
		empty := funcQuerier(func(context.Context, adldap.SearchRequest) ([]adldap.Entry, error) { return nil, nil })
		if _, err := directory.FindUniqueQuery(t.Context(), empty, "DC=example,DC=test", sel, nil); !errors.Is(err, directory.ErrNotFound) {
			t.Fatalf("empty err = %v, want ErrNotFound", err)
		}
		dup := funcQuerier(func(context.Context, adldap.SearchRequest) ([]adldap.Entry, error) {
			return []adldap.Entry{{DN: "CN=A,DC=example,DC=test"}, {DN: "CN=B,DC=example,DC=test"}}, nil
		})
		if _, err := directory.FindUniqueQuery(t.Context(), dup, "DC=example,DC=test", sel, nil); !errors.Is(err, directory.ErrAmbiguous) {
			t.Fatalf("dup err = %v, want ErrAmbiguous", err)
		}
	})

	t.Run("RootDSEQuery and ReadRootDSEQuery", func(t *testing.T) {
		t.Parallel()
		q := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			if req.BaseDN != "" || req.Scope != adldap.ScopeBaseObject || req.Filter != "(objectClass=*)" {
				t.Fatalf("unexpected RootDSE query: %+v", req)
			}
			return []adldap.Entry{{
				DN: "",
				Attributes: []adldap.Attribute{
					{Name: schema.RootDSEDefaultNamingContext, Values: [][]byte{[]byte("DC=example,DC=test")}},
					{Name: schema.RootDSEConfigurationNamingContext, Values: [][]byte{[]byte("CN=Configuration,DC=example,DC=test")}},
					{Name: schema.RootDSEDNSHostName, Values: [][]byte{[]byte("dc01.example.test")}},
				},
			}}, nil
		})
		raw, err := directory.RootDSEQuery(t.Context(), q)
		if err != nil || raw.DN != "" {
			t.Fatalf("RootDSEQuery = (%+v, %v)", raw, err)
		}
		meta, err := directory.ReadRootDSEQuery(t.Context(), q)
		if err != nil || meta.DefaultNamingContext != "DC=example,DC=test" || meta.DNSHostName != "dc01.example.test" {
			t.Fatalf("ReadRootDSEQuery = (%+v, %v)", meta, err)
		}
		if _, err := directory.ReadRootDSEQuery(t.Context(), nil); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("nil querier err = %v, want ErrMalformed", err)
		}
	})
}
