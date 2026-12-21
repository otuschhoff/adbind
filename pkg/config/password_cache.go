package config

import (
	"errors"
	"time"
)

const (
	maxPasswordCacheFreshTTL    = 300 * time.Second
	maxPasswordCacheAbsTTL      = 24 * time.Hour
	maxPasswordCacheVerifierTTL = 7 * 24 * time.Hour
	maxPasswordCacheEntries     = 100000
	minPasswordCacheBytes       = 1024
	maxPasswordCacheBytes       = 1 << 30
)

// ValidatePasswordCache checks concrete retention/capacity bounds even when the
// cache is disabled; callers must resolve omitted defaults before validation.
func ValidatePasswordCache(cache EffectivePasswordCache) error {
	if cache.FreshTTL < 0 || cache.FreshTTL > maxPasswordCacheFreshTTL ||
		cache.AbsoluteTTL < time.Second || cache.AbsoluteTTL > maxPasswordCacheAbsTTL || cache.FreshTTL > cache.AbsoluteTTL ||
		cache.VerifierTTL < cache.AbsoluteTTL || cache.VerifierTTL > maxPasswordCacheVerifierTTL ||
		cache.MaxEntries < 1 || cache.MaxEntries > maxPasswordCacheEntries || cache.MaxBytes < minPasswordCacheBytes || cache.MaxBytes > maxPasswordCacheBytes {
		return errors.New("ldap_proxy.auth.password_cache limits exceed supported ranges")
	}
	return nil
}
