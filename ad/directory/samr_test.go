package directory_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestIsOrdinaryGroupAndClasses(t *testing.T) {
	t.Parallel()
	entry := &adldap.Entry{
		DN: "CN=Grp,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			{Name: "objectClass", Values: [][]byte{[]byte("top"), []byte("group")}},
			{Name: "sAMAccountType", Values: [][]byte{[]byte(directory.SAMGroupObject)}},
			{Name: "adminCount", Values: [][]byte{[]byte("0")}},
			{Name: "isCriticalSystemObject", Values: [][]byte{[]byte("FALSE")}},
		},
	}
	if !directory.IsOrdinaryGroup(entry, 1100) {
		t.Fatal("expected ordinary group")
	}
	if directory.IsOrdinaryGroup(entry, 512) {
		t.Fatal("expected RID < 1000 to be rejected")
	}
	if !directory.HasExactObjectClass(entry, "group") {
		t.Fatal("expected group objectClass match")
	}
	dup := &adldap.Entry{
		Attributes: []adldap.Attribute{
			{Name: "objectClass", Values: [][]byte{[]byte("group")}},
			{Name: "objectClass;binary", Values: [][]byte{[]byte("group")}},
		},
	}
	if directory.HasExactObjectClass(dup, "group") {
		t.Fatal("expected optioned objectClass to be rejected")
	}
}

func TestCheckDirectMembersRequiresVisibilityWitness(t *testing.T) {
	t.Parallel()
	const groupDN = "CN=Grp,DC=example,DC=test"
	guid := secdesc.GUID{1, 2, 3, 4}

	// Absent member with no (member=*) witness must return ErrMemberAbsenceUnproven.
	qNoWitness := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		return nil, nil
	})
	if _, err := directory.CheckDirectMembers(t.Context(), qNoWitness, groupDN, guid.String(), []string{"CN=Alice,DC=example,DC=test"}, true); !errors.Is(err, directory.ErrMemberAbsenceUnproven) {
		t.Fatalf("err = %v, want ErrMemberAbsenceUnproven", err)
	}

	// Present member for wantPresent=true -> no delta; absent member with witness -> delta index 1.
	qMixed := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
		hit := []adldap.Entry{{
			DN:         groupDN,
			Attributes: []adldap.Attribute{{Name: schema.AttrObjectGUID, Values: [][]byte{guid.Bytes()}}},
		}}
		if strings.Contains(req.Filter, "CN=Alice") && !strings.Contains(req.Filter, "(!") {
			return hit, nil
		}
		if strings.Contains(req.Filter, "CN=Bob") && strings.Contains(req.Filter, "(!") && strings.Contains(req.Filter, "(member=*)") {
			return hit, nil
		}
		return nil, nil
	})
	delta, err := directory.CheckDirectMembers(t.Context(), qMixed, groupDN, guid.String(), []string{
		"CN=Alice,DC=example,DC=test",
		"CN=Bob,DC=example,DC=test",
	}, true)
	if err != nil || len(delta) != 1 || delta[0] != 1 {
		t.Fatalf("delta = (%v, %v), want ([1], nil)", delta, err)
	}
}
