package ldapproxy

import (
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
)

func TestVerifierPreservesExactPasswordBytes(t *testing.T) {
	policy, err := normalizePasswordPolicy(config.EffectivePasswordCache{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	store := testCredentialStore(t, policy, time.Now)
	generation := "generation"
	if _, ok := store.put("identity", "CN=user", "user", "", []byte("\u00e9A\xff"), generation, store.revisionFor(generation)); !ok {
		t.Fatal("insertion")
	}
	for _, password := range []string{"e\u0301A\xff", "\u00e9a\xff", "\u00e9A\xfe", "\u00e9A"} {
		if _, ok := store.match("user", []byte(password), generation); ok {
			t.Fatal("verifier normalized or truncated password")
		}
	}
	if _, ok := store.match("user", []byte("\u00e9A\xff"), generation); !ok {
		t.Fatal("byte-exact password did not match")
	}
}
