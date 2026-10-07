package ldapattr

import (
	"reflect"
	"strings"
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

func FuzzSIDAndGUID(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0})
	f.Add(make([]byte, 16))
	f.Fuzz(func(t *testing.T, raw []byte) {
		sid := ExtractSID(string(raw))
		if sid != "" && (len(raw) < 8 || raw[0] != 1 || raw[1] > 15 || len(raw) != 8+4*int(raw[1]) || !strings.HasPrefix(sid, "S-1-")) {
			t.Fatal("accepted malformed SID")
		}
		guid := FormatGUID(raw)
		if guid != "" && (len(raw) != 16 || len(guid) != 36) {
			t.Fatal("accepted malformed GUID")
		}
	})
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
