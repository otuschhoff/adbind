package dns

import (
	"time"

	core "github.com/otuschhoff/adbind/ad/compat/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
)

// NewServerTierManager creates a server-tier manager using the package logger and fallback delay.
func NewServerTierManager(fallbackWait time.Duration) ServerTierManager {
	return core.NewTiers(fallbackWait, func(level, format string, args ...any) {
		if level == "debug" {
			logging.Debugf(format, args...)
		} else {
			logging.Infof(format, args...)
		}
	})
}
func normalizeDomainKey(domain string) string        { return core.NormalizeDomainKey(domain) }
func isDomainMatch(name, domain string) bool         { return core.IsDomainMatch(name, domain) }
func removeServers(source, remove []string) []string { return core.RemoveServers(source, remove) }
