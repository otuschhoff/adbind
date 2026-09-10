package krb5

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v8/client"
)

// TestMemoryClientCache_Clear tests cache clearing.
func TestMemoryClientCache_Clear(t *testing.T) {
	cache := NewMemoryClientCache()
	callCount := 0

	// Add to cache
	cache.GetOrCreate("key1", func() (*client.Client, error) {
		callCount++
		return nil, nil
	})
	if callCount != 1 {
		t.Fatalf("expected 1 creator call, got %d", callCount)
	}

	// Clear cache
	cache.Clear()

	// Should recreate after clear
	cache.GetOrCreate("key1", func() (*client.Client, error) {
		callCount++
		return nil, nil
	})
	if callCount != 2 {
		t.Fatalf("expected 2 creator calls after clear, got %d", callCount)
	}
}

// TestConfigBuilder_NewConfig tests config creation.
func TestConfigBuilder_NewConfig(t *testing.T) {
	builder := NewConfigBuilder()
	cfg := builder.NewConfig()

	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
}

// TestConfigBuilder_EnsureRealm tests realm configuration.
func TestConfigBuilder_EnsureRealm(t *testing.T) {
	builder := NewConfigBuilder()
	cfg := builder.NewConfig()

	builder.EnsureRealm(cfg, "EXAMPLE.COM", "kdc.example.com")

	if len(cfg.Realms) != 1 {
		t.Fatalf("expected 1 realm, got %d", len(cfg.Realms))
	}
	if cfg.Realms[0].Realm != "EXAMPLE.COM" {
		t.Fatalf("expected realm EXAMPLE.COM, got %s", cfg.Realms[0].Realm)
	}
	if len(cfg.Realms[0].KDC) != 1 || cfg.Realms[0].KDC[0] != "kdc.example.com" {
		t.Fatalf("expected KDC kdc.example.com, got %v", cfg.Realms[0].KDC)
	}
}

// TestConfigBuilder_EnsureRealm_CaseInsensitive tests case-insensitive realm matching.
func TestConfigBuilder_EnsureRealm_CaseInsensitive(t *testing.T) {
	builder := NewConfigBuilder()
	cfg := builder.NewConfig()

	builder.EnsureRealm(cfg, "example.com", "kdc1.example.com")
	builder.EnsureRealm(cfg, "EXAMPLE.COM", "kdc2.example.com")

	if len(cfg.Realms) != 1 {
		t.Fatalf("expected 1 realm (case-insensitive), got %d", len(cfg.Realms))
	}
	if len(cfg.Realms[0].KDC) != 2 {
		t.Fatalf("expected 2 KDCs, got %d", len(cfg.Realms[0].KDC))
	}
}

// TestConfigBuilder_EnsureRealm_DuplicateKDC tests duplicate KDC prevention.
func TestConfigBuilder_EnsureRealm_DuplicateKDC(t *testing.T) {
	builder := NewConfigBuilder()
	cfg := builder.NewConfig()

	builder.EnsureRealm(cfg, "EXAMPLE.COM", "kdc.example.com")
	builder.EnsureRealm(cfg, "EXAMPLE.COM", "kdc.example.com")

	if len(cfg.Realms[0].KDC) != 1 {
		t.Fatalf("expected 1 KDC (no duplicates), got %d", len(cfg.Realms[0].KDC))
	}
}

// TestConfigBuilder_EnsureTGSOptions tests TGS option configuration.
func TestConfigBuilder_EnsureTGSOptions(t *testing.T) {
	builder := NewConfigBuilder()
	cfg := builder.NewConfig()

	builder.EnsureTGSOptions(cfg)

	if !cfg.LibDefaults.Canonicalize {
		t.Fatal("expected canonicalization enabled")
	}
	if cfg.LibDefaults.AllowWeakCrypto {
		t.Fatal("expected weak crypto disabled")
	}
	if len(cfg.LibDefaults.DefaultTktEnctypeIDs) != 2 || cfg.LibDefaults.DefaultTktEnctypeIDs[0] != 18 || cfg.LibDefaults.DefaultTktEnctypeIDs[1] != 17 {
		t.Fatalf("expected DefaultTktEnctypeIDs [18 17], got %v", cfg.LibDefaults.DefaultTktEnctypeIDs)
	}
	if len(cfg.LibDefaults.DefaultTGSEnctypeIDs) != 2 || cfg.LibDefaults.DefaultTGSEnctypeIDs[0] != 18 || cfg.LibDefaults.DefaultTGSEnctypeIDs[1] != 17 {
		t.Fatalf("expected DefaultTGSEnctypeIDs [18 17], got %v", cfg.LibDefaults.DefaultTGSEnctypeIDs)
	}
	if len(cfg.LibDefaults.PermittedEnctypeIDs) != 2 || cfg.LibDefaults.PermittedEnctypeIDs[0] != 18 || cfg.LibDefaults.PermittedEnctypeIDs[1] != 17 {
		t.Fatalf("expected PermittedEnctypeIDs [18 17], got %v", cfg.LibDefaults.PermittedEnctypeIDs)
	}
}

// TestConfigBuilder_MakeCacheKey tests cache key generation.
func TestConfigBuilder_MakeCacheKey(t *testing.T) {
	builder := NewConfigBuilder()

	key1 := builder.MakeCacheKey("user@REALM")
	key2 := builder.MakeCacheKey("user@REALM")

	if key1 != key2 {
		t.Fatal("expected same key for same inputs")
	}

	// Different principal should give different key
	key3 := builder.MakeCacheKey("other@REALM")
	if key1 == key3 {
		t.Fatal("expected different key for different principal")
	}

	// Key should not change for the same principal/keytab inputs
	key4 := builder.MakeCacheKey("user@REALM")
	if key1 != key4 {
		t.Fatal("expected stable key for same inputs")
	}
}

// TestAuthenticator_StripSPNRealm tests SPN realm stripping.
func TestAuthenticator_StripSPNRealm(t *testing.T) {
	auth := NewAuthenticator(
		NewMemoryClientCache(),
		NewConfigBuilder(),
		NewTicketCache(),
	)

	tests := []struct {
		input    string
		expected string
	}{
		{"ldap/server.com@REALM.COM", "ldap/server.com"},
		{"host/server", "host/server"},
		{"ldap/server@REALM", "ldap/server"},
		{"krbtgt/REALM@REALM", "krbtgt/REALM"},
	}

	for _, tt := range tests {
		result := auth.StripSPNRealm(tt.input)
		if result != tt.expected {
			t.Fatalf("StripSPNRealm(%s): expected %s, got %s", tt.input, tt.expected, result)
		}
	}
}

// TestAuthenticator_SetDebug tests debug flag configuration.
func TestAuthenticator_SetDebug(t *testing.T) {
	cache := NewMemoryClientCache()
	config := NewConfigBuilder()
	auth := NewAuthenticator(cache, config, NewTicketCache())

	auth.SetDebug(true, true, true)
	// Debug flags are set on the authenticator and passed to dependencies

	auth.SetDebug(false, false, false)
	// Debug flags are now disabled
}

// TestTicketCache_FormatExpiry tests ticket expiry formatting.
func TestTicketCache_FormatExpiry(t *testing.T) {
	tc := NewTicketCache()

	// Zero time should format as "unknown"
	formatted := tc.FormatExpiry(time.Time{})
	if formatted != "unknown" {
		t.Fatalf("expected 'unknown' for zero time, got %s", formatted)
	}

	// Non-zero time should format as RFC3339
	now := time.Now()
	formatted = tc.FormatExpiry(now)
	if formatted == "unknown" {
		t.Fatal("expected RFC3339 format for non-zero time")
	}
	if !strings.Contains(formatted, "T") {
		t.Fatal("expected RFC3339 format (contains T)")
	}
}

// BenchmarkClientCache_GetOrCreate benchmarks cache operations.
func BenchmarkClientCache_GetOrCreate(b *testing.B) {
	cache := NewMemoryClientCache()
	creator := func() (*client.Client, error) {
		return nil, nil
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cache.GetOrCreate("key", creator)
	}
}

// BenchmarkConfigBuilder_MakeCacheKey benchmarks cache key generation.
func BenchmarkConfigBuilder_MakeCacheKey(b *testing.B) {
	builder := NewConfigBuilder()
	cfg := builder.NewConfig()
	builder.EnsureRealm(cfg, "EXAMPLE.COM", "kdc.example.com")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		builder.MakeCacheKey("user@REALM")
	}
}

// BenchmarkAuthenticator_StripSPNRealm benchmarks SPN processing.
func BenchmarkAuthenticator_StripSPNRealm(b *testing.B) {
	auth := NewAuthenticator(
		NewMemoryClientCache(),
		NewConfigBuilder(),
		NewTicketCache(),
	)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		auth.StripSPNRealm("ldap/server.com@REALM.COM")
	}
}

type testTopologyProvider struct {
	servers map[string][]string
}

func (p testTopologyProvider) KRBServersForDomain(domain string) []string {
	if p.servers == nil {
		return nil
	}
	return append([]string(nil), p.servers[domain]...)
}

func (p testTopologyProvider) KnownDomains() []string {
	if p.servers == nil {
		return nil
	}
	result := make([]string, 0, len(p.servers))
	for domain := range p.servers {
		result = append(result, domain)
	}
	return result
}

func TestServiceKDCCandidatesUseTopologyProvider(t *testing.T) {
	SetTopologyProvider(testTopologyProvider{servers: map[string][]string{
		"example.com": {"dc2.example.com", "dc1.example.com"},
	}})
	t.Cleanup(func() {
		SetTopologyProvider(nil)
	})

	s := &Service{}
	candidates := s.kdcCandidatesForRealm("EXAMPLE.COM", "")
	want := []string{"dc2.example.com:88", "dc1.example.com:88"}
	if !reflect.DeepEqual(candidates, want) {
		t.Fatalf("unexpected candidates: got=%v want=%v", candidates, want)
	}
}
