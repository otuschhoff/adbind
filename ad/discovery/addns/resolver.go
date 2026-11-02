// Package addns adapts a borrowed AD DNS client for service discovery.
// New is cache-free; NewCached owns bounded discovery-only memory reuse.
// Neither constructor owns or closes the borrowed DNS client.
package addns

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
)

type Resolver struct {
	client *addns.Client
	cached *cachedResolver
}

var _ discovery.Resolver = (*Resolver)(nil)

func New(client *addns.Client) (*Resolver, error) {
	if client == nil {
		return nil, fmt.Errorf("explicit AD DNS owner required")
	}
	return &Resolver{client: client}, nil
}

func (resolver *Resolver) LookupHost(ctx context.Context, name string) ([]string, error) {
	if resolver.cached != nil {
		result, err := resolver.lookupCached(ctx, name, false)
		return append([]string(nil), result.addresses...), err
	}
	return resolver.lookupHost(ctx, name)
}

func (resolver *Resolver) lookupHost(ctx context.Context, name string) ([]string, error) {
	result, err := resolver.client.LookupHost(dnswire.WithPurpose(ctx, string(dns.PurposeDiscovery)), name)
	if err != nil {
		return nil, err
	}
	addresses := make([]string, len(result.Addresses))
	for index, address := range result.Addresses {
		addresses[index] = address.String()
	}
	return addresses, nil
}

func (resolver *Resolver) LookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	if resolver.cached != nil {
		result, err := resolver.lookupCached(ctx, name, true)
		return result.canonical, cloneRecords(result.records), err
	}
	return resolver.lookupSRV(ctx, name)
}

func (resolver *Resolver) lookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	result, err := resolver.client.LookupSRV(dnswire.WithPurpose(ctx, string(dns.PurposeDiscovery)), name)
	if errors.Is(err, addns.ErrNotFound) || errors.Is(err, addns.ErrNoData) {
		// Discovery treats confirmed absent site records differently from outages.
		err = errors.Join(err, &net.DNSError{Name: name, Err: err.Error(), IsNotFound: true})
	}
	return result.Canonical, result.Records, err
}

// Invalidate performs no I/O. Cached adapters conservatively discard all
// discovery answers/dependency leases; cache-free adapters have nothing to
// invalidate. Call Refresh explicitly to requalify DNS servers.
func (resolver *Resolver) Invalidate(string) {
	if resolver.cached != nil {
		resolver.cached.cache.Invalidate()
	}
}

func (resolver *Resolver) Refresh(ctx context.Context) (addns.TopologyResult, error) {
	resolver.Invalidate("")
	return resolver.client.Refresh(ctx)
}
