package directory_test

import (
	"context"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestFindUserAccounts(t *testing.T) {
	t.Parallel()
	const baseDN = "DC=example,DC=test"
	guid := secdesc.GUID{7, 8}
	q := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		return []adldap.Entry{{
			DN: "CN=Alice,DC=example,DC=test",
			Attributes: []adldap.Attribute{
				{Name: schema.AttrObjectGUID, Values: [][]byte{guid.Bytes()}},
				{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
				{Name: "cn", Values: [][]byte{[]byte("Alice")}},
				{Name: "displayName", Values: [][]byte{[]byte("Alice Smith")}},
				{Name: "userPrincipalName", Values: [][]byte{[]byte("alice@example.test")}},
				{Name: schema.AttrUserAccountControl, Values: [][]byte{[]byte("512")}},
				{Name: "accountExpires", Values: [][]byte{[]byte("0")}},
				{Name: "lockoutTime", Values: [][]byte{[]byte("0")}},
			},
		}}, nil
	})
	got, err := directory.FindUserAccounts(t.Context(), q, baseDN, "alice")
	if err != nil || len(got) != 1 || got[0].UAC != 512 || got[0].GUID != guid.String() {
		t.Fatalf("FindUserAccounts = (%+v, %v)", got, err)
	}
}
