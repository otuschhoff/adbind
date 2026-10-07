package config

import (
	"testing"
	"time"
)

func TestVerifierRetentionConfigurationAndClone(t *testing.T) {
	cfg := windowsPlan(t, `
ldap_proxy:
  auth:
    password_cache:
      enabled: true
      fresh_ttl: 60s
      absolute_ttl: 1h
      verifier_ttl: 8h
`)
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		t.Fatal(err)
	}
	cache := settings.LDAPProxy.Auth.PasswordCache
	if cache.AbsoluteTTL != time.Hour || cache.VerifierTTL != 8*time.Hour {
		t.Fatal("duration policy lost", cache)
	}
	clone := *cfg
	clone.cloneWindows()
	*cfg.LDAPProxy.Auth.PasswordCache.VerifierTTL = time.Hour
	if *clone.LDAPProxy.Auth.PasswordCache.VerifierTTL != 8*time.Hour {
		t.Fatal("verifier duration pointer shared by clone")
	}
}
