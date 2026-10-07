package ldapclient

import (
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func validatedLDAPSPN(config Config, host string) (string, error) {
	realm := strings.ToUpper(strings.TrimSuffix(config.DNSDomain, "."))
	if realm == "" {
		if index := strings.LastIndexByte(config.KerberosPrincipal, '@'); index >= 0 {
			realm = strings.ToUpper(config.KerberosPrincipal[index+1:])
		}
	}
	if realm == "" {
		return "", fmt.Errorf("LDAP GSSAPI requires an explicit target realm")
	}
	expected := "ldap/" + strings.ToLower(strings.TrimSuffix(host, ".")) + "@" + realm
	if config.KerberosServiceSPN == "" {
		return expected, nil
	}
	spn := config.KerberosServiceSPN
	if !strings.Contains(spn, "@") {
		spn += "@" + realm
	}
	if !strings.EqualFold(spn, expected) {
		return "", &ldaptransport.ProtectionError{Host: host, Err: fmt.Errorf("LDAP SPN must identify the connected DC and target realm: expected %s", expected)}
	}
	return expected, nil
}
