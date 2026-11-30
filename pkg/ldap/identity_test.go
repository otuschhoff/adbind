package ldap

import (
	"errors"
	"testing"
	"time"

	gldap "github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

type identitySearchFixture struct{ entries []*gldap.Entry }

func (s identitySearchFixture) Search(*gldap.SearchRequest) ([]*gldap.Entry, error) {
	return s.entries, nil
}

func (s identitySearchFixture) SearchWithContext(req *gldap.SearchRequest, _ time.Duration) ([]*gldap.Entry, error) {
	return s.Search(req)
}

func TestLegacyFacadeUsesExplicitPOSIXPolicy(t *testing.T) {
	for _, value := range []string{"", "bad", "0", "1tail", "4294967295"} {
		entry := gldap.NewEntry("CN=alice,DC=example,DC=com", map[string][]string{
			"uidNumber": {value}, "gidNumber": {value}, "objectSid": {"S-1-5-21-5-7-6-1001"},
		})
		source := identitySearchFixture{[]*gldap.Entry{entry}}
		user := NewUserSearcher(nil, newMockConnProvider(), source)
		group := NewGroupSearcher(nil, newMockConnProvider(), source)
		sid := NewSIDResolver(nil, newMockConnProvider(), source)
		checks := []func() error{
			func() error { _, err := user.GetUserByName("alice"); return err },
			func() error { _, err := user.GetUserByUID(1001); return err },
			func() error { _, err := user.GetUserBySID("S-1-5-21-5-7-6-1001"); return err },
			func() error { _, err := group.GetGroupByName("alice"); return err },
			func() error { _, err := group.GetGroupByGID(1001); return err },
			func() error { _, err := sid.SIDToUID("S-1-5-21-5-7-6-1001"); return err },
			func() error { _, err := sid.SIDToGID("S-1-5-21-5-7-6-1001"); return err },
		}
		for _, check := range checks {
			var typed *ldapattr.MappingError
			if err := check(); !errors.As(err, &typed) {
				t.Fatalf("facade bypassed policy for %q: %v", value, err)
			}
		}
	}
}
