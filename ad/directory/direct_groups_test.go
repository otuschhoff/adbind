package directory_test

import (
	"context"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestListDirectGroupsForMember(t *testing.T) {
	t.Parallel()
	const baseDN = "OU=Groups,DC=example,DC=test"
	g1 := secdesc.GUID{1}
	g2 := secdesc.GUID{2}
	q := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		return []adldap.Entry{
			{
				DN: "CN=Dev,OU=Groups,DC=example,DC=test",
				Attributes: []adldap.Attribute{
					{Name: schema.AttrObjectGUID, Values: [][]byte{g2.Bytes()}},
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("res_dev")}},
				},
			},
			{
				DN: "CN=Ops,OU=Groups,DC=example,DC=test",
				Attributes: []adldap.Attribute{
					{Name: schema.AttrObjectGUID, Values: [][]byte{g1.Bytes()}},
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("res_ops")}},
				},
			},
		}, nil
	})
	all, err := directory.ListDirectGroupsForMember(t.Context(), q, baseDN, "CN=Alice,DC=example,DC=test", nil)
	if err != nil || len(all) != 2 || all[0].GUID != g1.String() || all[1].GUID != g2.String() {
		t.Fatalf("all = (%+v, %v)", all, err)
	}
	filtered, err := directory.ListDirectGroupsForMember(t.Context(), q, baseDN, "CN=Alice,DC=example,DC=test", map[string]bool{g2.String(): true})
	if err != nil || len(filtered) != 1 || filtered[0].Account != "res_dev" {
		t.Fatalf("filtered = (%+v, %v)", filtered, err)
	}
}
