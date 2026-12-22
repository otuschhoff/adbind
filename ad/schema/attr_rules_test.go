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

func TestValidSAMAccountNameAndGroupName(t *testing.T) {
	t.Parallel()
	for _, good := range []string{"alice", "svc.ops-1", "res_team"} {
		if !schema.ValidSAMAccountName(good) || !schema.ValidGroupName(good) {
			t.Errorf("expected %q valid for both SAM and group name", good)
		}
	}
	for _, bad := range []string{"", " alice", "dom\\alice", "alice@example.test", "bad/name", "bad\x00name"} {
		if schema.ValidSAMAccountName(bad) {
			t.Errorf("ValidSAMAccountName(%q) = true, want false", bad)
		}
	}
	for _, bad := range []string{"", " res_ops", "bad*group", "bad[1]", "bad:name", "bad\u202egroup", "bad\u200bgroup"} {
		if schema.ValidGroupName(bad) {
			t.Errorf("ValidGroupName(%q) = true, want false", bad)
		}
	}
}
