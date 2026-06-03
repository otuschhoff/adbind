package ldapattr

import (
	"reflect"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestEntryToGroupInfoPrefersMemberDNs(t *testing.T) {
	entry := &ldap.Entry{DN: "CN=devs,DC=example,DC=com"}
	entry.Attributes = []*ldap.EntryAttribute{
		{Name: "sAMAccountName", Values: []string{"devs"}},
		{Name: "gidNumber", Values: []string{"5032"}},
		{Name: "member", Values: []string{"CN=Axel Englert,OU=Users,DC=example,DC=com", "CN=Sahitya Illuru,OU=Users,DC=example,DC=com"}},
		{Name: "memberUid", Values: []string{"axel englert", "sahitya illuru"}},
	}

	grp := EntryToGroupInfo(entry)
	if grp == nil {
		t.Fatal("EntryToGroupInfo returned nil")
	}

	want := []string{"CN=Axel Englert,OU=Users,DC=example,DC=com", "CN=Sahitya Illuru,OU=Users,DC=example,DC=com"}
	if !reflect.DeepEqual(grp.Members, want) {
		t.Fatalf("Members = %#v, want %#v", grp.Members, want)
	}
}

func TestEntryToGroupInfoFallsBackToMemberUID(t *testing.T) {
	entry := &ldap.Entry{DN: "CN=ops,DC=example,DC=com"}
	entry.Attributes = []*ldap.EntryAttribute{
		{Name: "sAMAccountName", Values: []string{"ops"}},
		{Name: "gidNumber", Values: []string{"5042"}},
		{Name: "memberUid", Values: []string{"alice", "bob"}},
	}

	grp := EntryToGroupInfo(entry)
	if grp == nil {
		t.Fatal("EntryToGroupInfo returned nil")
	}

	want := []string{"alice", "bob"}
	if !reflect.DeepEqual(grp.Members, want) {
		t.Fatalf("Members = %#v, want %#v", grp.Members, want)
	}
}
