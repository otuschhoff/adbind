package domain

import (
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

func TestComputerMetadataDoesNotUseFirstMultivaluedName(t *testing.T) {
	for _, attribute := range []string{"sAMAccountName", "dNSHostName"} {
		attrs := map[string][]string{"objectClass": {"computer"}, "objectSid": {"S-1-5-21-5-7-6-3001"}}
		attrs[attribute] = []string{"other", "target"}
		d := identityDomain(t, ldap.NewEntry("CN=host,DC=example,DC=test", attrs))
		for _, name := range []string{"other", "target"} {
			if sid, err := d.GetComputerSID(name); sid != "" || !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
				t.Fatalf("multivalued %s first-wins or hidden: %q %v", attribute, sid, err)
			}
		}
	}
}
