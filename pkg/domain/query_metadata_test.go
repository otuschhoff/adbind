package domain

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/persist"
	bolterrors "go.etcd.io/bbolt/errors"
)

func TestQueryMetadataRejectsDuplicateCandidates(t *testing.T) {
	for _, attribute := range []string{"netbios", "domain-sid", "computer-sid"} {
		t.Run(attribute, func(t *testing.T) {
			attrs := map[string][]string{"objectClass": {"domainDNS"}, "netBIOSName": {"EXAMPLE"}, "objectSid": {"S-1-5-21-5-7-6"}}
			if attribute == "computer-sid" {
				attrs["objectClass"] = []string{"computer"}
				attrs["sAMAccountName"] = []string{"host$"}
			}
			d := identityDomain(t, ldap.NewEntry("CN=first,DC=example,DC=test", attrs), ldap.NewEntry("CN=second,DC=example,DC=test", attrs))
			var value string
			var err error
			switch attribute {
			case "netbios":
				value, err = d.GetNetbiosName()
			case "domain-sid":
				var sid SID
				sid, err = d.GetDomainSID()
				value = string(sid)
			case "computer-sid":
				value, err = d.GetComputerSID("host")
			}
			if value != "" || !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
				t.Fatalf("duplicate metadata first-wins: %q %v", value, err)
			}
		})
	}
}

func TestWarmQueryMetadataCannotHideClosedStorage(t *testing.T) {
	user := posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001")
	d := identityDomain(t, user, ldap.NewEntry("DC=example,DC=test", map[string][]string{
		"objectClass": {"domainDNS"}, "netBIOSName": {"EXAMPLE"}, "objectSid": {"S-1-5-21-5-7-6"},
	}), ldap.NewEntry("CN=host,DC=example,DC=test", map[string][]string{
		"objectClass": {"computer"}, "sAMAccountName": {"host$"}, "objectSid": {"S-1-5-21-5-7-6-3001"},
	}))
	calls := []func() (string, error){
		d.GetNetbiosName,
		func() (string, error) { sid, err := d.GetDomainSID(); return string(sid), err },
		func() (string, error) { return d.GetComputerSID("host") },
		func() (string, error) { sid, _, err := d.LookupName("alice"); return sid, err },
		func() (string, error) { name, _, err := d.LookupSID("S-1-5-21-5-7-6-1001"); return name, err },
		func() (string, error) { return d.ResolveMemberName(user.DN) },
	}
	for _, call := range calls {
		if value, err := call(); err != nil || value == "" {
			t.Fatalf("warm fixture failed: %q %v", value, err)
		}
	}
	if err := persist.Global().Close(); err != nil {
		t.Fatal(err)
	}
	for _, call := range calls {
		if value, err := call(); value != "" || !errors.Is(err, bolterrors.ErrDatabaseNotOpen) {
			t.Fatalf("closed storage became stale success/absence: %q %v", value, err)
		}
	}
}
