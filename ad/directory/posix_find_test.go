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

func TestFindPOSIXUsersAndGroups(t *testing.T) {
	t.Parallel()
	const baseDN = "DC=example,DC=test"
	aliceGUID := secdesc.GUID{1, 2}
	devGUID := secdesc.GUID{3, 4}

	userEntry := adldap.Entry{
		DN: "CN=Alice,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			{Name: schema.AttrObjectGUID, Values: [][]byte{aliceGUID.Bytes()}},
			{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
			{Name: "cn", Values: [][]byte{[]byte("Alice")}},
			{Name: schema.AttrUIDNumber, Values: [][]byte{[]byte("5001")}},
			{Name: schema.AttrGIDNumber, Values: [][]byte{[]byte("5000")}},
			{Name: "homeDirectory", Values: [][]byte{[]byte("/home/alice")}},
		},
	}
	if !directory.HasPOSIXUserAttrs(&userEntry) {
		t.Fatal("expected HasPOSIXUserAttrs=true")
	}

	qUser := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		return []adldap.Entry{userEntry}, nil
	})
	users, err := directory.FindPOSIXUsers(t.Context(), qUser, baseDN, "alice", "homeDirectory")
	if err != nil || len(users) != 1 || users[0].UIDNumber != "5001" || users[0].HomeDirectory != "/home/alice" {
		t.Fatalf("FindPOSIXUsers = (%+v, %v)", users, err)
	}
	u, _, err := directory.FindUniquePOSIXUser(t.Context(), qUser, baseDN, "alice", "homeDirectory")
	if err != nil || u.GUID != aliceGUID.String() {
		t.Fatalf("FindUniquePOSIXUser = (%+v, %v)", u, err)
	}

	groupEntry := adldap.Entry{
		DN: "CN=dev,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			{Name: schema.AttrObjectGUID, Values: [][]byte{devGUID.Bytes()}},
			{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("dev")}},
			{Name: "cn", Values: [][]byte{[]byte("dev")}},
			{Name: schema.AttrGIDNumber, Values: [][]byte{[]byte("5000")}},
		},
	}
	if !directory.HasPOSIXGroupAttrs(&groupEntry) {
		t.Fatal("expected HasPOSIXGroupAttrs=true")
	}

	qGroup := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		return []adldap.Entry{groupEntry}, nil
	})
	groups, err := directory.FindPOSIXGroups(t.Context(), qGroup, baseDN, "dev", "")
	if err != nil || len(groups) != 1 || groups[0].GIDNumber != "5000" {
		t.Fatalf("FindPOSIXGroups = (%+v, %v)", groups, err)
	}

	qEmpty := funcQuerier(func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
		return nil, nil
	})
	if _, _, err := directory.FindUniquePOSIXGroup(t.Context(), qEmpty, baseDN, "missing", ""); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("missing group err = %v, want ErrNotFound", err)
	}
}
