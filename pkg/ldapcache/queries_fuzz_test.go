package ldapcache

import (
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func FuzzQueryDNInvalidationKey(f *testing.F) {
	f.Add("CN=Σ+OU=People,DC=example,DC=test", "ou=people+cn=ς,dc=EXAMPLE,dc=TEST")
	f.Add("CN=a\\,b,DC=example,DC=test", "cn=a\\2cb,dc=example,dc=test")
	f.Fuzz(func(t *testing.T, left, right string) {
		if len(left) > 4096 || len(right) > 4096 {
			return
		}
		a, err := ldap.ParseDN(left)
		b, other := ldap.ParseDN(right)
		if err != nil || other != nil {
			return
		}
		if a.EqualFold(b) && CanonicalDNKey(a) != CanonicalDNKey(b) {
			t.Fatal("LDAP-equivalent DNs escaped observed-change invalidation")
		}
	})
}
