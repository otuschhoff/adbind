package domain

import (
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func FuzzProxyBindIdentityQuery(f *testing.F) {
	for _, name := range []string{"user", "user@example.test", "EXAMPLE.TEST\\user", "CN=user,DC=example,DC=test", "foreign\\user", "user*)(cn*)", "\x00"} {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		base, scope, filter, err := proxyIdentityQuery(name, "example.test", "DC=example,DC=test")
		if err != nil {
			return
		}
		if len(name) > 1024 || scope != ldap.ScopeBaseObject && scope != ldap.ScopeWholeSubtree {
			t.Fatal("identity query escaped its input/scope bounds")
		}
		if _, err := ldap.ParseDN(base); err != nil {
			t.Fatal("identity query returned an invalid DN")
		}
		if _, err := ldap.CompileFilter(filter); err != nil {
			t.Fatal("identity input escaped its filter value")
		}
	})
}
