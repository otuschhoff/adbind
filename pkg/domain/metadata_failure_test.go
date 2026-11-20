package domain

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestCachedMetadataRejectsIncompleteScan(t *testing.T) {
	for _, lookup := range []string{"netbios", "domain-sid", "computer-sid", "name", "sid"} {
		t.Run(lookup, func(t *testing.T) {
			if err := persist.CloseGlobal(); err != nil {
				t.Fatal(err)
			}
			store, err := persist.InitializeGlobal(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { persist.CloseGlobal() })
			d, err := New(Config{DNSDomain: "metadata.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
			if err != nil {
				t.Fatal(err)
			}
			attrs := map[string][]string{
				"objectClass": {"domainDNS"}, "netBIOSName": {"METADATA"},
				"objectSid": {"S-1-5-21-5-7-6"}, "sAMAccountName": {"target"},
			}
			if lookup == "computer-sid" {
				attrs["objectClass"] = []string{"computer"}
				attrs["sAMAccountName"] = []string{"target$"}
			}
			if lookup == "name" || lookup == "sid" {
				attrs["objectClass"] = []string{"user"}
			}
			if err := ldapcache.SaveProjectedEntry("dc.metadata.test", ldap.NewEntry("CN=aaa,"+d.baseDN, attrs), nil); err != nil {
				t.Fatal(err)
			}
			if err := store.DeletePrefix("ldap:idx:v2:"); err != nil {
				t.Fatal(err)
			}
			if err := store.SetJSON("ldap:obj:v2:metadata.test:cn=zzz,"+d.baseDN, "corrupt shape"); err != nil {
				t.Fatal(err)
			}
			var value string
			var kind int
			switch lookup {
			case "netbios":
				value, err = d.GetNetbiosName()
			case "domain-sid":
				var sid SID
				sid, err = d.GetDomainSID()
				value = string(sid)
			case "computer-sid":
				value, err = d.GetComputerSID("target")
			case "name":
				value, kind, err = d.LookupName("target")
			case "sid":
				value, kind, err = d.LookupSID("S-1-5-21-5-7-6")
			}
			if value != "" || kind != 0 || !errors.Is(err, persist.ErrCorrupt) {
				t.Fatalf("incomplete metadata scan returned success: %q type=%d err=%v", value, kind, err)
			}
			if d.cachedNetbiosName != "" || d.cachedDomainSID != "" {
				t.Fatal("failed scan promoted metadata to memory")
			}
		})
	}
}
