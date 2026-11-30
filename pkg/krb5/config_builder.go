package krb5

import (
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	credential "github.com/otuschhoff/adbind/ad/compat/credential"
	"github.com/otuschhoff/adbind/pkg/logging"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
)

// MemoryConfigBuilder implements ConfigBuilder for Kerberos configuration management.
type MemoryConfigBuilder struct {
	logger *logging.Logger

	debug atomic.Bool
}

// NewConfigBuilder creates a new Kerberos configuration builder.
func NewConfigBuilder(appLogger *logging.Logger) *MemoryConfigBuilder {
	return &MemoryConfigBuilder{logger: appLogger}
}

// NewConfig creates a fresh in-memory Kerberos configuration.
func (cb *MemoryConfigBuilder) NewConfig() *krbconfig.Config {
	cfg := krbconfig.New()
	return cfg
}

// EnsureRealm adds a KDC for a realm if not already present.
// If the realm doesn't exist, it creates it.
func (cb *MemoryConfigBuilder) EnsureRealm(cfg *krbconfig.Config, realm, kdc string) {
	if cfg == nil || realm == "" || kdc == "" {
		return
	}

	upperRealm := strings.ToUpper(realm)

	// Look for existing realm
	for i := range cfg.Realms {
		if !strings.EqualFold(cfg.Realms[i].Realm, upperRealm) {
			continue
		}
		if slices.Contains(cfg.Realms[i].KDC, kdc) {
			if cb.debug.Load() {
				cb.logger.Infof("[KRB5-CONFIG] KDC %s already in realm %s", kdc, upperRealm)
			}
			return
		}
		cfg.Realms[i].KDC = append(cfg.Realms[i].KDC, kdc)
		if cb.debug.Load() {
			cb.logger.Infof("[KRB5-CONFIG] Added KDC %s to realm %s", kdc, upperRealm)
		}
		return
	}

	// Create new realm with KDC
	cfg.Realms = append(cfg.Realms, krbconfig.Realm{
		Realm: upperRealm,
		KDC:   []string{kdc},
	})

	if cb.debug.Load() {
		cb.logger.Infof("[KRB5-CONFIG] Created new realm %s with KDC %s", upperRealm, kdc)
	}
}

// EnsureTGSOptions configures TGS ticket options.
// Sets canonicalization, renewal lifetime, and other TGS parameters.
func (cb *MemoryConfigBuilder) EnsureTGSOptions(cfg *krbconfig.Config) {
	if cfg == nil {
		return
	}
	wasDNS := cfg.LibDefaults.DNSLookupKDC
	credential.Configure(cfg)
	if wasDNS && cb.debug.Load() {
		cb.logger.Info("[KRB5-CONFIG] Disabled DNS KDC lookup (using explicit KDC)")
	}
}

// MakeCacheKey creates a stable cache key for a principal.
func (cb *MemoryConfigBuilder) MakeCacheKey(principal string) string {
	return fmt.Sprintf("principal=%s", principal)
}

// SetDebug enables/disables debug logging for config operations.
func (cb *MemoryConfigBuilder) SetDebug(enabled bool) {
	cb.debug.Store(enabled)
}
