package schema_test

import (
	"testing"

	"github.com/otuschhoff/adbind/ad/schema"
)

func TestAccountAttributeWireNames(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		got  string
		want string
	}{
		{name: "object class", got: schema.AttrObjectClass, want: "objectClass"},
		{name: "sam account name", got: schema.AttrSAMAccountName, want: "sAMAccountName"},
		{name: "object guid", got: schema.AttrObjectGUID, want: "objectGUID"},
		{name: "object sid", got: schema.AttrObjectSID, want: "objectSid"},
		{name: "account control", got: schema.AttrUserAccountControl, want: "userAccountControl"},
		{name: "member", got: schema.AttrMember, want: "member"},
		{name: "member of", got: schema.AttrMemberOf, want: "memberOf"},
		{name: "uid number", got: schema.AttrUIDNumber, want: "uidNumber"},
		{name: "gid number", got: schema.AttrGIDNumber, want: "gidNumber"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.got != tt.want {
				t.Fatalf("wire name = %q, want %q", tt.got, tt.want)
			}
		})
	}
}

func TestIsLinkAttribute(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"member", "MEMBER", "memberOf", "managedBy", "msExchCoManagedObjectsBL", "manager", "directReports"} {
		if !schema.IsLinkAttribute(name) {
			t.Errorf("IsLinkAttribute(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"", "cn", "sAMAccountName", "description"} {
		if schema.IsLinkAttribute(name) {
			t.Errorf("IsLinkAttribute(%q) = true, want false", name)
		}
	}
}
