package ldapattr

import (
	"errors"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func TestRejectRangedAttributesMatchesOptionsNotSubstrings(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		attr string
		want error
	}{
		{name: "range before another option", attr: "member;range=0-9;binary", want: ErrInvalidMapping},
		{name: "range after another option", attr: "MEMBER;binary;RANGE=0-9", want: ErrInvalidMapping},
		{name: "unrelated attribute", attr: "memberOf;binary;range=0-9", want: nil},
		{name: "unrelated option", attr: "member;x-range=0-9", want: nil},
		{name: "plain attribute", attr: "member", want: nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			entry := ldap.NewEntry("", map[string][]string{tt.attr: nil})
			if err := RejectRangedAttributes(entry, "member"); !errors.Is(err, tt.want) {
				t.Errorf("range validation for %q = %v, want %v", tt.attr, err, tt.want)
			}
		})
	}
}

func TestGroupProjectionRefusesUnassembledMemberRanges(t *testing.T) {
	for _, attribute := range []string{"member;range=0-1499", "MEMBER;range=1500-*", "memberUid;range=0-*", "msSFU30MemberUid;range=0-1499"} {
		entry := ldap.NewEntry("CN=extra,DC=test", map[string][]string{"sAMAccountName": {"extra"}, "gidNumber": {"2001"}, attribute: {"alice"}})
		if group, err := EntryToGroupInfo(entry); group != nil || !errors.Is(err, ErrInvalidMapping) {
			t.Fatalf("incomplete %s became a group: %+v %v", attribute, group, err)
		}
	}
}
