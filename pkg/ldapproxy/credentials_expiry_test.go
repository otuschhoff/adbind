package ldapproxy

import (
	"bytes"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
)

func TestCredentialStoreWipesIdleExpiredSecrets(t *testing.T) {
	policy, err := normalizePasswordPolicy(config.EffectivePasswordCache{Enabled: true, AbsoluteTTL: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	store := testCredentialStore(t, policy, time.Now)
	defer store.close()
	match, ok := store.put("id", "CN=user", "user", "", []byte("password"), "generation", store.revisionFor("generation"))
	if !ok {
		t.Fatal("insertion")
	}
	store.mu.Lock()
	secret := store.records[match.token.key].Value.(*credentialRecord).password
	store.mu.Unlock()
	// Inspect without invoking lazy expiry: the timer must clear idle secrets.
	deadline := time.Now().Add(2 * time.Second)
	for {
		store.mu.Lock()
		expired := store.stats.Passwords == 0
		wiped := bytes.Equal(secret, make([]byte, len(secret)))
		store.mu.Unlock()
		if expired {
			if !wiped {
				t.Fatal("expired password was not wiped")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("idle secret did not expire")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
