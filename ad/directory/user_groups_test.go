package directory_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

func TestResolveUserGroups(t *testing.T) {
	t.Parallel()
	const (
		domainBase = "DC=example,DC=test"
		devDN      = "CN=dev,DC=example,DC=test"
		foreignDN  = "CN=ext,DC=other,DC=test"
	)
	q := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
		if strings.Contains(req.Filter, "gidNumber=5000") {
			return []adldap.Entry{{
				DN: devDN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("dev")}},
				},
			}}, nil
		}
		return []adldap.Entry{{
			DN: devDN,
			Attributes: []adldap.Attribute{
				{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("dev")}},
				{Name: "groupType", Values: [][]byte{[]byte("-2147483646")}},
				{Name: schema.AttrGIDNumber, Values: [][]byte{[]byte("5000")}},
			},
		}}, nil
	})

	got, err := directory.ResolveUserGroups(t.Context(), q, domainBase, []string{devDN, foreignDN}, "5000")
	if err != nil || !got.Complete || got.POSIXPrimaryGroup != "dev" || len(got.Groups) != 2 {
		t.Fatalf("ResolveUserGroups = (%+v, %v)", got, err)
	}
	if !got.Groups[1].HasPOSIX || got.Groups[1].Account != "dev" {
		t.Fatalf("resolved dev group = %+v", got.Groups)
	}
}

func TestMatchUniquePrincipal(t *testing.T) {
	t.Parallel()
	const domainBase = "DC=example,DC=test"
	q := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		return []adldap.Entry{
			{
				DN: "CN=Alice,DC=example,DC=test",
				Attributes: []adldap.Attribute{
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
				},
			},
			{
				DN: "CN=Alice2,DC=example,DC=test",
				Attributes: []adldap.Attribute{
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice2")}},
				},
			},
		}, nil
	})

	hit, _, err := directory.MatchUniquePrincipal(t.Context(), q, domainBase, "alice", directory.MatchOptions{
		Kinds: []directory.PrincipalKind{directory.PrincipalUser},
	})
	if err != nil || hit == nil || hit.Text(schema.AttrSAMAccountName) != "alice" {
		t.Fatalf("exact match = (%+v, %v)", hit, err)
	}

	_, matches, err := directory.MatchUniquePrincipal(t.Context(), q, domainBase, "ali", directory.MatchOptions{
		Kinds: []directory.PrincipalKind{directory.PrincipalUser},
	})
	if !errors.Is(err, directory.ErrAmbiguous) || len(matches) != 2 {
		t.Fatalf("ambiguous = (%d, %v), want 2 + ErrAmbiguous", len(matches), err)
	}
}
