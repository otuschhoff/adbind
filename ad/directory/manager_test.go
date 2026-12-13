package directory_test

import (
	"context"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestResolveManagerAndMemberDetails(t *testing.T) {
	t.Parallel()
	const (
		domainBase = "DC=example,DC=test"
		mgrDN      = "CN=adm_ops,DC=example,DC=test"
		aliceDN    = "CN=Alice,DC=example,DC=test"
		foreignDN  = "CN=Bob,DC=other,DC=test"
	)
	mgrGUID := secdesc.GUID{9}
	aliceSID, _ := secdesc.ParseSID("S-1-5-21-1-2-3-1001")
	aliceSIDWire, _ := secdesc.EncodeSID(aliceSID)

	q := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
		if req.Scope == adldap.ScopeBaseObject {
			return []adldap.Entry{{
				DN: mgrDN,
				Attributes: []adldap.Attribute{
					{Name: "objectClass", Values: [][]byte{[]byte("top"), []byte("group")}},
					{Name: schema.AttrObjectGUID, Values: [][]byte{mgrGUID.Bytes()}},
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("adm_ops")}},
				},
			}}, nil
		}
		return []adldap.Entry{{
			DN: aliceDN,
			Attributes: []adldap.Attribute{
				{Name: "objectClass", Values: [][]byte{[]byte("top"), []byte("person"), []byte("user")}},
				{Name: schema.AttrObjectSID, Values: [][]byte{aliceSIDWire}},
				{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
				{Name: "displayName", Values: [][]byte{[]byte("Alice Smith")}},
				{Name: schema.AttrUserAccountControl, Values: [][]byte{[]byte("512")}},
				{Name: "uidNumber", Values: [][]byte{[]byte("5000")}},
				{Name: "gidNumber", Values: [][]byte{[]byte("5000")}},
			},
		}}, nil
	})

	mgr, err := directory.ResolveManager(t.Context(), q, domainBase, mgrDN)
	if err != nil || mgr.Kind != directory.PrincipalGroup || mgr.Account != "adm_ops" || mgr.GUID != mgrGUID {
		t.Fatalf("ResolveManager = (%+v, %v)", mgr, err)
	}

	details, complete, err := directory.ResolveMemberDetails(t.Context(), q, domainBase, []string{aliceDN, foreignDN})
	if err != nil || !complete || len(details) != 2 {
		t.Fatalf("ResolveMemberDetails = (%+v, %t, %v)", details, complete, err)
	}
	if details[0].Kind != directory.PrincipalUser || details[0].Account != "alice" || !details[0].HasPOSIX || details[0].Enabled == nil || !*details[0].Enabled {
		t.Fatalf("details[0] = %+v", details[0])
	}
	if details[1].Kind != directory.PrincipalForeign {
		t.Fatalf("details[1] = %+v, want foreign", details[1])
	}
}
