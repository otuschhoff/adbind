// Package addns adapts a borrowed, cache-free AD DNS client for service
// discovery. It never owns or closes that client.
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

type Resolver struct{ client *addns.Client }

var _ discovery.Resolver = (*Resolver)(nil)

func New(client *addns.Client) (*Resolver, error) {
	if client == nil {
		return nil, fmt.Errorf("explicit AD DNS owner required")
	}
	return &Resolver{client: client}, nil
}

func (resolver *Resolver) LookupHost(ctx context.Context, name string) ([]string, error) {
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
	result, err := resolver.client.LookupSRV(dnswire.WithPurpose(ctx, string(dns.PurposeDiscovery)), name)
	if errors.Is(err, addns.ErrNotFound) || errors.Is(err, addns.ErrNoData) {
		// Discovery treats confirmed absent site records differently from outages.
		err = errors.Join(err, &net.DNSError{Name: name, Err: err.Error(), IsNotFound: true})
	}
	return result.Canonical, result.Records, err
}

// Invalidate does not refresh topology: answers are never cached. Call Refresh
// explicitly to requalify AD DNS servers and receive partial/failure evidence.
func (resolver *Resolver) Invalidate(string) {}

func (resolver *Resolver) Refresh(ctx context.Context) (addns.TopologyResult, error) {
	return resolver.client.Refresh(ctx)
}
