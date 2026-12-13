package directory_test

import (
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestFindOrdinaryGroupByGUIDAndResolveSameDomainMembers(t *testing.T) {
	t.Parallel()
	const (
		baseDN   = "DC=example,DC=test"
		localSID = "S-1-5-21-1-2-3"
		groupDN  = "CN=res_ops,DC=example,DC=test"
		aliceDN  = "CN=Alice,DC=example,DC=test"
	)
	groupGUID := secdesc.GUID{1, 2, 3, 4}
	aliceGUID := secdesc.GUID{5, 6, 7, 8}
	groupSID, _ := secdesc.ParseSID(localSID + "-1100")
	groupSIDWire, _ := secdesc.EncodeSID(groupSID)
	aliceSID, _ := secdesc.ParseSID(localSID + "-1200")
	aliceSIDWire, _ := secdesc.EncodeSID(aliceSID)

	qGroup := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		return []adldap.Entry{{
			DN: groupDN,
			Attributes: []adldap.Attribute{
				{Name: schema.AttrObjectGUID, Values: [][]byte{groupGUID.Bytes()}},
				{Name: schema.AttrObjectSID, Values: [][]byte{groupSIDWire}},
				{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("res_ops")}},
				{Name: "sAMAccountType", Values: [][]byte{[]byte(directory.SAMGroupObject)}},
				{Name: "adminCount", Values: [][]byte{[]byte("0")}},
				{Name: "isCriticalSystemObject", Values: [][]byte{[]byte("FALSE")}},
			},
		}}, nil
	})
	grp, err := directory.FindOrdinaryGroupByGUID(t.Context(), qGroup, baseDN, localSID, groupGUID.String())
	if err != nil || grp.Account != "res_ops" || grp.RID != 1100 {
		t.Fatalf("FindOrdinaryGroupByGUID = (%+v, %v)", grp, err)
	}

	qProtected := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		return []adldap.Entry{{
			DN: groupDN,
			Attributes: []adldap.Attribute{
				{Name: schema.AttrObjectGUID, Values: [][]byte{groupGUID.Bytes()}},
				{Name: schema.AttrObjectSID, Values: [][]byte{groupSIDWire}},
				{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("res_ops")}},
				{Name: "sAMAccountType", Values: [][]byte{[]byte(directory.SAMGroupObject)}},
				{Name: "adminCount", Values: [][]byte{[]byte("1")}},
				{Name: "isCriticalSystemObject", Values: [][]byte{[]byte("FALSE")}},
			},
		}}, nil
	})
	if _, protErr := directory.FindOrdinaryGroupByGUID(t.Context(), qProtected, baseDN, localSID, groupGUID.String()); !errors.Is(protErr, directory.ErrProtectedGroup) {
		t.Fatalf("protected group err = %v, want ErrProtectedGroup", protErr)
	}

	qUser := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		return []adldap.Entry{{
			DN: aliceDN,
			Attributes: []adldap.Attribute{
				{Name: schema.AttrObjectGUID, Values: [][]byte{aliceGUID.Bytes()}},
				{Name: schema.AttrObjectSID, Values: [][]byte{aliceSIDWire}},
				{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
				{Name: "sAMAccountType", Values: [][]byte{[]byte(directory.SAMNormalUserAccount)}},
			},
		}}, nil
	})
	users, err := directory.ResolveSameDomainMembers(t.Context(), qUser, baseDN, localSID, []string{"alice"}, false)
	if err != nil || len(users) != 1 || users[0].GUID != aliceGUID.String() {
		t.Fatalf("ResolveSameDomainMembers = (%+v, %v)", users, err)
	}
}
