package dns

import (
	"context"
	"fmt"
	"time"
)

// LookupHostCached performs a host lookup using the compatibility resolver.
func LookupHostCached(hostname string) ([]string, error) {
	return LookupHostCachedContext(context.Background(), hostname)
}

// LookupHostCachedContext allows callers to cancel the entire host lookup.
func LookupHostCachedContext(parent context.Context, hostname string) ([]string, error) {
	ctx, cancel := context.WithTimeout(parent, LookupTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("before cached host lookup: %w", err)
	}
	addrs, err := compatibilityResolver().LookupHost(ctx, hostname)
	if err != nil {
		return addrs, fmt.Errorf("look up cached host: %w", err)
	}
	return addrs, nil
}

// LookupAddrCached performs a reverse lookup using the compatibility resolver.
func LookupAddrCached(ipAddr string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), LookupTimeout)
	defer cancel()
	names, err := compatibilityResolver().LookupAddr(ctx, ipAddr)
	if err != nil {
		return names, fmt.Errorf("look up cached reverse address: %w", err)
	}
	return names, nil
}

func compatibilityResolver() *CachingResolver {
	if current := initializedResolver(); current != nil {
		return current
	}
	tiers := NewServerTierManager(0)
	tiers.SetOSServers(LoadOSDNSServers())
	const ttl = time.Hour
	return NewResolver(NewMemoryCache(ttl), NewMemoryHostCache(ttl), tiers, &Config{NegativeTTL: ttl})
}
