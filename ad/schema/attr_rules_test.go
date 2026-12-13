package schema_test

import (
	"testing"

	"github.com/otuschhoff/adbind/ad/schema"
)

func TestValidAttributeName(t *testing.T) {
	t.Parallel()
	for _, valid := range []string{"cn", "sAMAccountName", "msDS-SupportedEncryptionTypes", "uidNumber"} {
		if !schema.ValidAttributeName(valid) {
			t.Errorf("ValidAttributeName(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{"", "1bad", "bad_attr", "bad;binary", "bad name"} {
		if schema.ValidAttributeName(invalid) {
			t.Errorf("ValidAttributeName(%q) = true, want false", invalid)
		}
	}
}

func TestIsProtectedAttribute(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"objectGUID", "objectSid", "unicodePwd", "nTSecurityDescriptor", "uSNChanged"} {
		if reason, ok := schema.IsProtectedAttribute(name); !ok || reason == "" {
			t.Errorf("IsProtectedAttribute(%q) = (%q, %t), want protected", name, reason, ok)
		}
	}
	if _, ok := schema.IsProtectedAttribute("description"); ok {
		t.Fatal("description should not be protected")
	}
}
