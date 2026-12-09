package config

import (
	"errors"
	"time"
)

// ValidatePasswordCache checks concrete retention/capacity bounds even when the
// cache is disabled; callers must resolve omitted defaults before validation.
func ValidatePasswordCache(cache EffectivePasswordCache) error {
	if cache.FreshTTL < 0 || cache.FreshTTL > 300*time.Second ||
		cache.AbsoluteTTL < time.Second || cache.AbsoluteTTL > 24*time.Hour || cache.FreshTTL > cache.AbsoluteTTL ||
		cache.VerifierTTL < cache.AbsoluteTTL || cache.VerifierTTL > 7*24*time.Hour ||
		cache.MaxEntries < 1 || cache.MaxEntries > 100000 || cache.MaxBytes < 1024 || cache.MaxBytes > 1<<30 {
		return errors.New("ldap_proxy.auth.password_cache limits exceed supported ranges")
	}
	return nil
}
