package ldapproxy

import (
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
)

func TestAuthPolicyDefaultsAndInvalidCredentialCacheFailExplicitly(t *testing.T) {
	a, err := newAuthenticator(nil, config.EffectiveAuth{})
	if err != nil || a.policy.Mode != "single_dc" || a.policy.Deadline != 10*time.Second || a.policy.MaxDCs != 3 ||
		a.policy.MaxConcurrent != 64 || a.policy.CallerRatePerSecond != 10 || a.policy.AccountRatePerSecond != 1 {
		t.Fatal("authentication policy changed defaults", a, err)
	}
	for _, policy := range []config.EffectiveAuth{
		{Mode: "unknown"},
		{Deadline: time.Millisecond},
		{MaxDCs: 9},
		{MaxConcurrent: -1},
		{CallerRatePerSecond: 1001},
		{AccountRatePerSecond: -1},
		{PasswordCache: config.EffectivePasswordCache{Enabled: true, AbsoluteTTL: 24*time.Hour + time.Second}},
	} {
		if _, err := newAuthenticator(nil, policy); err == nil {
			t.Fatal("invalid/unsupported authentication policy accepted", policy)
		}
	}
}
