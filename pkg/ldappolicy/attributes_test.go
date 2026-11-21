package ldappolicy

import (
	"strings"
	"testing"
)

func TestSensitiveAttributesCoverOptionsAndPasswordFamilies(t *testing.T) {
	for _, name := range []string{"unicodePwd", "USERPASSWORD;binary", "msDS-ManagedPassword", "msLAPS-EncryptedDSRMPasswordHistory;binary", "ntSecurityDescriptor", "msFVE-RecoveryPassword"} {
		if !SensitiveAttribute(name) {
			t.Fatal("sensitive attribute permitted", name)
		}
	}
	for _, name := range []string{"cn", "sAMAccountName", "member", "memberOf", "a", "a0", "a-"} {
		if SensitiveAttribute(name) || !AttributeName(strings.ToLower(name)) {
			t.Fatal("identity attribute rejected", name)
		}
	}
	for _, name := range []string{"", "*", "+", "1.1", "0a", "-a", "CN", "cn\u00e9", "cn;binary", "cn value"} {
		if AttributeName(name) {
			t.Fatal("invalid policy attribute accepted", name)
		}
	}
}
