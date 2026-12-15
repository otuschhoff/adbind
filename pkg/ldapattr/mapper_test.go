package ldapattr

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func TestEntryToGroupInfoRejectsRepeatedMembershipDescriptions(t *testing.T) {
	t.Parallel()
	const member = "member"
	const memberUID = "memberUid"
	const accountName = "sAMAccountName"
	const gidNumber = "gidNumber"
	for _, attribute := range []string{member, memberUID, "msSFU30MemberUid"} {
		t.Run(attribute, func(t *testing.T) {
			t.Parallel()
			entry := ldap.NewEntry("CN=devs,DC=example,DC=com", map[string][]string{
				accountName: {"devs"}, gidNumber: {"5032"}, attribute: {},
			})
			entry.Attributes = append(entry.Attributes,
				ldap.NewEntryAttribute(strings.ToUpper(attribute), []string{"CN=Alice,DC=example,DC=com"}))
			group, err := EntryToGroupInfo(entry)
			mapping, ok := errors.AsType[*MappingError](err)
			if group != nil || !errors.Is(err, ErrInvalidMapping) || !ok || mapping.Attribute != attribute {
				t.Fatalf("group = %+v, error = %v; want invalid mapping for %s", group, err, attribute)
			}
		})
	}
}

func TestEntryToGroupInfoPrefersMemberDNs(t *testing.T) {
	entry := &ldap.Entry{DN: "CN=devs,DC=example,DC=com"}
	entry.Attributes = []*ldap.EntryAttribute{
		{Name: "sAMAccountName", Values: []string{"devs"}},
		{Name: "gidNumber", Values: []string{"5032"}},
		{Name: "member", Values: []string{"CN=Axel Englert,OU=Users,DC=example,DC=com", "CN=Sahitya Illuru,OU=Users,DC=example,DC=com"}},
		{Name: "memberUid", Values: []string{"axel englert", "sahitya illuru"}},
	}

	grp, err := EntryToGroupInfo(entry)
	if err != nil {
		t.Fatal(err)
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

	grp, err := EntryToGroupInfo(entry)
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"alice", "bob"}
	if !reflect.DeepEqual(grp.Members, want) {
		t.Fatalf("Members = %#v, want %#v", grp.Members, want)
	}
}
