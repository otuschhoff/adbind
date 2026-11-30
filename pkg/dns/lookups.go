package dns

import (
	"context"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// LookupHostCached performs a standalone lookup using OS-configured DNS.
func LookupHostCached(appLogger *logging.Logger, hostname string) ([]string, error) {
	return LookupHostCachedContext(context.Background(), appLogger, hostname)
}

// LookupHostCachedContext allows callers to cancel the entire host lookup.
func LookupHostCachedContext(parent context.Context, appLogger *logging.Logger, hostname string) ([]string, error) {
	ctx, cancel := context.WithTimeout(parent, LookupTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("before cached host lookup: %w", err)
	}
	addrs, err := osResolver(appLogger).LookupHost(ctx, hostname)
	if err != nil {
		return addrs, fmt.Errorf("look up cached host: %w", err)
	}
	return addrs, nil
}

// LookupAddrCached performs a standalone reverse lookup using OS-configured DNS.
func LookupAddrCached(appLogger *logging.Logger, ipAddr string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	names, err := osResolver(appLogger).LookupAddr(ctx, ipAddr)
	if err != nil {
		return names, fmt.Errorf("look up cached reverse address: %w", err)
	}
	return names, nil
}

func osResolver(appLogger *logging.Logger) *CachingResolver {
	tiers := NewServerTierManager(appLogger, 0)
	tiers.SetOSServers(LoadOSDNSServers(appLogger))
	const ttl = time.Hour
	return NewResolver(NewMemoryCache(appLogger, ttl), NewMemoryHostCache(appLogger, ttl), tiers, &Config{NegativeTTL: ttl})
}
