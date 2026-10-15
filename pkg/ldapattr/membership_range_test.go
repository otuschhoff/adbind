package ldapattr

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestGroupProjectionRefusesUnassembledMemberRanges(t *testing.T) {
	for _, attribute := range []string{"member;range=0-1499", "MEMBER;range=1500-*", "memberUid;range=0-*", "msSFU30MemberUid;range=0-1499"} {
		entry := ldap.NewEntry("CN=extra,DC=test", map[string][]string{"sAMAccountName": {"extra"}, "gidNumber": {"2001"}, attribute: {"alice"}})
		if group, err := EntryToGroupInfo(entry); group != nil || !errors.Is(err, ErrInvalidMapping) {
			t.Fatalf("incomplete %s became a group: %+v %v", attribute, group, err)
		}
	}
}
