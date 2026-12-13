package directory_test

import (
	"context"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestListEffectiveGroupAndUserMatrices(t *testing.T) {
	t.Parallel()
	const (
		domainBase = "DC=example,DC=test"
		groupDN    = "CN=Ops,DC=example,DC=test"
		aliceDN    = "CN=Alice,DC=example,DC=test"
	)
	groupGUID := secdesc.GUID{1}
	aliceGUID := secdesc.GUID{2}
	groupSID, _ := secdesc.ParseSID("S-1-5-21-1-2-3-1100")
	groupSIDWire, _ := secdesc.EncodeSID(groupSID)
	aliceSID, _ := secdesc.ParseSID("S-1-5-21-1-2-3-1200")
	aliceSIDWire, _ := secdesc.EncodeSID(aliceSID)

	qGroup := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
		if strings.Contains(req.Filter, "sAMAccountName=ops") {
			return []adldap.Entry{{
				DN: groupDN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrObjectGUID, Values: [][]byte{groupGUID.Bytes()}},
					{Name: schema.AttrObjectSID, Values: [][]byte{groupSIDWire}},
					{Name: "cn", Values: [][]byte{[]byte("Ops")}},
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("ops")}},
				},
			}}, nil
		}
		return []adldap.Entry{{
			DN: aliceDN,
			Attributes: []adldap.Attribute{
				{Name: schema.AttrObjectGUID, Values: [][]byte{aliceGUID.Bytes()}},
				{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
				{Name: "displayName", Values: [][]byte{[]byte("Alice Smith")}},
				{Name: schema.AttrUserAccountControl, Values: [][]byte{[]byte("512")}},
			},
		}}, nil
	})
	gm, err := directory.ListEffectiveGroupMemberMatrix(t.Context(), qGroup, domainBase, domainBase, "(sAMAccountName=ops)", directory.MatrixOptions{MaxObjects: 10, MaxLinks: 100})
	if err != nil || gm.Incomplete || len(gm.Groups) != 1 || len(gm.Users) != 1 || gm.Users[0].Account != "alice" {
		t.Fatalf("group matrix = (%+v, %v)", gm, err)
	}

	qUser := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
		if strings.Contains(req.Filter, "sAMAccountName=alice") {
			return []adldap.Entry{{
				DN: aliceDN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrObjectGUID, Values: [][]byte{aliceGUID.Bytes()}},
					{Name: schema.AttrObjectSID, Values: [][]byte{aliceSIDWire}},
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
					{Name: "displayName", Values: [][]byte{[]byte("Alice Smith")}},
					{Name: schema.AttrUserAccountControl, Values: [][]byte{[]byte("512")}},
				},
			}}, nil
		}
		return []adldap.Entry{{
			DN: groupDN,
			Attributes: []adldap.Attribute{
				{Name: schema.AttrObjectGUID, Values: [][]byte{groupGUID.Bytes()}},
				{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("ops")}},
				{Name: "cn", Values: [][]byte{[]byte("Ops")}},
				{Name: "groupType", Values: [][]byte{[]byte("-2147483646")}},
			},
		}}, nil
	})
	um, err := directory.ListEffectiveUserGroupMatrix(t.Context(), qUser, domainBase, domainBase, "(sAMAccountName=alice)", directory.MatrixOptions{MaxObjects: 10, MaxLinks: 100})
	if err != nil || um.Incomplete || len(um.Users) != 1 || len(um.Groups) != 1 || um.Groups[0].Account != "ops" {
		t.Fatalf("user matrix = (%+v, %v)", um, err)
	}
}
