package dns

import (
	"time"

	core "github.com/otuschhoff/adbind/internal/dnsowner"
	"github.com/otuschhoff/adbind/pkg/logging"
)

// ServerTierManager configures DNS endpoints and computes lookup plans.
// Construct it with NewServerTierManager.
type ServerTierManager struct {
	serverEndpoints
	sitePreferences
	lookupPlans
}

// Each view shares the same SDK tier state. The SDK's concrete tier type
// is private to its module.
type serverEndpoints interface {
	SetDebug(bool)
	OSServers() []string
	SetOSServers([]string)
	DomainServers(string) []string
	SetDomainServers(string, []string)
}

type sitePreferences interface {
	SiteServers(domain, site string) []string
	SetSiteServers(domain, site string, servers []string)
	SetSitePreference(domain, site string) error
}

type lookupPlans interface {
	LookupPlan(name string) (preferred, fallback []string)
	LookupPlanWithReason(name string) (preferred, fallback []string, reason *LookupPlanReason)
	SetDefaultLookupDomain(domain string)
}

// NewServerTierManager creates a server-tier manager using the package logger and fallback delay.
func NewServerTierManager(appLogger *logging.Logger, fallbackWait time.Duration) *ServerTierManager {
	tiers := core.NewTiers(fallbackWait, func(level, format string, args ...any) {
		if appLogger == nil {
			return
		}
		if level == "debug" {
			appLogger.Debugf(format, args...)
		} else {
			appLogger.Infof(format, args...)
		}
	})
	return &ServerTierManager{serverEndpoints: tiers, sitePreferences: tiers, lookupPlans: tiers}
}

func normalizeDomainKey(domain string) string        { return core.NormalizeDomainKey(domain) }
func removeServers(source, remove []string) []string { return core.RemoveServers(source, remove) }
