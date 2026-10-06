package krb5

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"

	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
)

// configBuilder implements ConfigBuilder for Kerberos configuration management.
type configBuilder struct {
	debug atomic.Bool
}

var strongEnctypeNames = []string{"aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"}
var strongEnctypeIDs = []int32{18, 17}

// NewConfigBuilder creates a new Kerberos configuration builder.
func NewConfigBuilder() ConfigBuilder {
	return &configBuilder{}
}

// NewConfig creates a fresh in-memory Kerberos configuration.
func (cb *configBuilder) NewConfig() *krbconfig.Config {
	cfg := krbconfig.New()
	return cfg
}

// EnsureRealm adds a KDC for a realm if not already present.
// If the realm doesn't exist, it creates it.
func (cb *configBuilder) EnsureRealm(cfg *krbconfig.Config, realm, kdc string) {
	if cfg == nil || realm == "" || kdc == "" {
		return
	}

	upperRealm := strings.ToUpper(realm)

	// Look for existing realm
	for i := range cfg.Realms {
		if strings.EqualFold(cfg.Realms[i].Realm, upperRealm) {
			// Check if KDC already exists
			for _, existing := range cfg.Realms[i].KDC {
				if existing == kdc {
					if cb.debug.Load() {
						logging.Infof("[KRB5-CONFIG] KDC %s already in realm %s", kdc, upperRealm)
					}
					return
				}
			}
			// Add KDC to existing realm
			cfg.Realms[i].KDC = append(cfg.Realms[i].KDC, kdc)
			if cb.debug.Load() {
				logging.Infof("[KRB5-CONFIG] Added KDC %s to realm %s", kdc, upperRealm)
			}
			return
		}
	}

	// Create new realm with KDC
	cfg.Realms = append(cfg.Realms, krbconfig.Realm{
		Realm: upperRealm,
		KDC:   []string{kdc},
	})

	if cb.debug.Load() {
		logging.Infof("[KRB5-CONFIG] Created new realm %s with KDC %s", upperRealm, kdc)
	}
}

// EnsureTGSOptions configures TGS ticket options.
// Sets canonicalization, renewal lifetime, and other TGS parameters.
func (cb *configBuilder) EnsureTGSOptions(cfg *krbconfig.Config) {
	if cfg == nil {
		return
	}

	// Enforce strong crypto only (AES256/AES128). This affects both AS-REQ and TGS-REQ.
	cfg.LibDefaults.AllowWeakCrypto = false
	cfg.LibDefaults.DefaultTGSEnctypes = append([]string(nil), strongEnctypeNames...)
	cfg.LibDefaults.DefaultTktEnctypes = append([]string(nil), strongEnctypeNames...)
	cfg.LibDefaults.PermittedEnctypes = append([]string(nil), strongEnctypeNames...)
	cfg.LibDefaults.DefaultTGSEnctypeIDs = append([]int32(nil), strongEnctypeIDs...)
	cfg.LibDefaults.DefaultTktEnctypeIDs = append([]int32(nil), strongEnctypeIDs...)
	cfg.LibDefaults.PermittedEnctypeIDs = append([]int32(nil), strongEnctypeIDs...)

	// Enable host canonicalization for service ticket acquisition
	if !cfg.LibDefaults.Canonicalize {
		cfg.LibDefaults.Canonicalize = true
	}

	// Set renewal lifetime based on ticket lifetime
	if cfg.LibDefaults.RenewLifetime == 0 {
		if cfg.LibDefaults.TicketLifetime > 0 {
			cfg.LibDefaults.RenewLifetime = cfg.LibDefaults.TicketLifetime
		} else {
			// Default to 24 hours if not specified
			cfg.LibDefaults.RenewLifetime = 24 * time.Hour
		}
	}

	// Ensure DNS lookup is disabled (we'll do it ourselves)
	if cfg.LibDefaults.DNSLookupKDC {
		cfg.LibDefaults.DNSLookupKDC = false
		if cb.debug.Load() {
			logging.Info("[KRB5-CONFIG] Disabled DNS KDC lookup (using explicit KDC)")
		}
	}
}

// MakeCacheKey creates a stable cache key for a principal.
func (cb *configBuilder) MakeCacheKey(principal string) string {
	return fmt.Sprintf("principal=%s", principal)
}

// SetDebug enables/disables debug logging for config operations.
func (cb *configBuilder) SetDebug(enabled bool) {
	cb.debug.Store(enabled)
}
