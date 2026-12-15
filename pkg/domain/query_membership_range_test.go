package domain

import (
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

func TestCachedMembershipFragmentsFailClosed(t *testing.T) {
	user := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	user.Attributes = append(user.Attributes, &ldap.EntryAttribute{Name: "memberOf;range=0-1499", Values: []string{"CN=extra,DC=example,DC=test"}})
	group := posixEntry("extra", "group", "", "2001", "S-1-5-21-5-7-6-2001")
	group.Attributes = append(group.Attributes, &ldap.EntryAttribute{Name: "member;range=0-1499", Values: []string{user.DN}})
	d := identityDomain(t, user, group)
	if values, err := d.GetUserGroups("alice"); values != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("cached ranged membership was empty/partial: %v %v", values, err)
	}
	if value, err := d.GetGroup("extra"); value != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("cached ranged group became empty: %+v %v", value, err)
	}
}
