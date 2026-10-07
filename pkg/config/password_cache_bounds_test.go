package config

import (
	"testing"
	"time"
)

func TestVerifierLifetimeBounds(t *testing.T) {
	cache := EffectivePasswordCache{FreshTTL: 300 * time.Second, AbsoluteTTL: 24 * time.Hour, VerifierTTL: 7 * 24 * time.Hour, MaxEntries: 1000, MaxBytes: 4 << 20}
	if err := ValidatePasswordCache(cache); err != nil {
		t.Fatal("maximum policy rejected", err)
	}
	cache.VerifierTTL = 23 * time.Hour
	if err := ValidatePasswordCache(cache); err == nil {
		t.Fatal("retention shorter than acceptance was allowed")
	}
	cache.VerifierTTL = 7*24*time.Hour + time.Nanosecond
	if err := ValidatePasswordCache(cache); err == nil {
		t.Fatal("verifier upper boundary not enforced")
	}
	cache.FreshTTL, cache.AbsoluteTTL, cache.VerifierTTL = 0, time.Second, time.Second
	if err := ValidatePasswordCache(cache); err != nil {
		t.Fatal("minimum zero-fresh policy rejected", err)
	}
}
