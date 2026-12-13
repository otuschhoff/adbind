package directory_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

func TestCollectSameDomainLinkDNsAndFormatLinkValue(t *testing.T) {
	t.Parallel()
	domainDN, err := adldap.ParseDN("DC=example,DC=test")
	if err != nil {
		t.Fatal(err)
	}
	got := directory.CollectSameDomainLinkDNs(domainDN, []string{
		"CN=Alice,OU=Eng,DC=example,DC=test",
		"cn=alice,ou=eng,dc=example,dc=test",
		"CN=Ext,DC=other,DC=test",
		"not-a-dn",
	})
	if len(got) != 1 || got[0] != "cn=Alice,ou=Eng,dc=example,dc=test" {
		t.Fatalf("CollectSameDomainLinkDNs = %v", got)
	}

	resolved := map[string]string{
		"cn=alice,ou=eng,dc=example,dc=test": "alice",
	}
	if label := directory.FormatLinkValue("CN=Alice,OU=Eng,DC=example,DC=test", resolved); label != "alice (Eng)" {
		t.Fatalf("FormatLinkValue resolved = %q, want %q", label, "alice (Eng)")
	}
	if label := directory.FormatLinkValue("CN=Bob,OU=Ops,DC=example,DC=test", nil); label != "Bob (Ops)" {
		t.Fatalf("FormatLinkValue fallback = %q, want %q", label, "Bob (Ops)")
	}
}

func TestPOSIXUserProjectionAttrsAndFilterGroupMatrixExtra(t *testing.T) {
	t.Parallel()
	attrs := directory.POSIXUserProjectionAttrs("homeDirectory")
	if !slices.Equal(attrs, []string{"uidNumber", "gidNumber", "homeDirectory", "loginShell", "gecos", "uid"}) {
		t.Fatalf("POSIXUserProjectionAttrs = %v", attrs)
	}
	if def := directory.POSIXUserProjectionAttrs(""); def[2] != "unixHomeDirectory" {
		t.Fatalf("default homeAttr = %q", def[2])
	}
	f := directory.FilterGroupMatrixExtra("adm_", "dev")
	if !strings.Contains(f, "(!(sAMAccountName=adm_*))") || !strings.Contains(f, "(description=*dev*)") {
		t.Fatalf("FilterGroupMatrixExtra = %q", f)
	}
}
