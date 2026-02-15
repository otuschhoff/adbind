package krb5

import (
	"fmt"
	"log"
	"strings"
	"time"

	krbconfig "github.com/jcmturner/gokrb5/v8/config"
)

// configBuilder implements ConfigBuilder for Kerberos configuration management.
type configBuilder struct {
	debug bool
}

// NewConfigBuilder creates a new Kerberos configuration builder.
func NewConfigBuilder() ConfigBuilder {
	return &configBuilder{}
}

// NewConfig creates a fresh in-memory Kerberos configuration.
func (cb *configBuilder) NewConfig() *krbconfig.Config {
	cfg := krbconfig.New()
	if cb.debug {
		log.Println("[KRB5-CONFIG] Created new Kerberos config")
	}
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
					if cb.debug {
						log.Printf("[KRB5-CONFIG] KDC %s already in realm %s", kdc, upperRealm)
					}
					return
				}
			}
			// Add KDC to existing realm
			cfg.Realms[i].KDC = append(cfg.Realms[i].KDC, kdc)
			if cb.debug {
				log.Printf("[KRB5-CONFIG] Added KDC %s to realm %s", kdc, upperRealm)
			}
			return
		}
	}

	// Create new realm with KDC
	cfg.Realms = append(cfg.Realms, krbconfig.Realm{
		Realm: upperRealm,
		KDC:   []string{kdc},
	})

	if cb.debug {
		log.Printf("[KRB5-CONFIG] Created new realm %s with KDC %s", upperRealm, kdc)
	}
}

// EnsureTGSOptions configures TGS ticket options.
// Sets canonicalization, renewal lifetime, and other TGS parameters.
func (cb *configBuilder) EnsureTGSOptions(cfg *krbconfig.Config) {
	if cfg == nil {
		return
	}

	// Enable host canonicalization for service ticket acquisition
	if !cfg.LibDefaults.Canonicalize {
		cfg.LibDefaults.Canonicalize = true
		if cb.debug {
			log.Println("[KRB5-CONFIG] Enabled canonicalization")
		}
	}

	// Set renewal lifetime based on ticket lifetime
	if cfg.LibDefaults.RenewLifetime == 0 {
		if cfg.LibDefaults.TicketLifetime > 0 {
			cfg.LibDefaults.RenewLifetime = cfg.LibDefaults.TicketLifetime
		} else {
			// Default to 24 hours if not specified
			cfg.LibDefaults.RenewLifetime = 24 * time.Hour
		}
		if cb.debug {
			log.Printf("[KRB5-CONFIG] Set renewal lifetime to %v", cfg.LibDefaults.RenewLifetime)
		}
	}

	// Ensure DNS lookup is disabled (we'll do it ourselves)
	if cfg.LibDefaults.DNSLookupKDC {
		cfg.LibDefaults.DNSLookupKDC = false
		if cb.debug {
			log.Println("[KRB5-CONFIG] Disabled DNS KDC lookup (using explicit KDC)")
		}
	}
}

// MakeCacheKey creates a unique cache key for a principal/keytab/config combination.
// The key includes realm information to ensure different realm configurations
// are cached separately.
func (cb *configBuilder) MakeCacheKey(principal, keytab string, cfg *krbconfig.Config) string {
	if cfg == nil || len(cfg.Realms) == 0 {
		key := fmt.Sprintf("principal=%s|keytab=%s", principal, keytab)
		if cb.debug {
			log.Printf("[KRB5-CONFIG] Generated cache key (no realms): %s", key)
		}
		return key
	}

	// Include realm names in cache key
	realms := make([]string, len(cfg.Realms))
	for i, r := range cfg.Realms {
		realms[i] = r.Realm
	}

	key := fmt.Sprintf("principal=%s|keytab=%s|realms=%s", principal, keytab, strings.Join(realms, ","))
	if cb.debug {
		log.Printf("[KRB5-CONFIG] Generated cache key (with realms): %s", key)
	}
	return key
}

// SetDebug enables/disables debug logging for config operations.
func (cb *configBuilder) SetDebug(enabled bool) {
	cb.debug = enabled
	if enabled {
		log.Println("[KRB5-CONFIG] Debug logging enabled")
	}
}
