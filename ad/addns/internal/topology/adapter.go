package topology

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
)

type srvEvidence struct {
	records  []*net.SRV
	complete bool
	err      error
}

type addressEvidence struct {
	result   dns.HostResult
	complete bool
	err      error
}

type resolver struct {
	client    *dns.Client
	budget    *dnswire.Budget
	limit     int
	mu        sync.Mutex
	hints     *dnswire.TTLHints
	srv       map[string]srvEvidence
	addresses map[string]addressEvidence
}

func (resolver *resolver) reset(hints *dnswire.TTLHints) {
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	resolver.hints = hints
	resolver.srv = make(map[string]srvEvidence)
	resolver.addresses = make(map[string]addressEvidence)
}

func (resolver *resolver) control(ctx context.Context) context.Context {
	resolver.mu.Lock()
	hints := resolver.hints
	resolver.mu.Unlock()
	return dns.WithPurpose(dnswire.WithControl(ctx, resolver.budget, hints), dns.PurposeBootstrap)
}

// Invalidate has no work because this adapter never stores reusable answers.
// Evidence below is reset for each serialized refresh, not a resolver cache.
func (resolver *resolver) Invalidate(string) {}

func (resolver *resolver) LookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	result, err := resolver.client.LookupSRV(resolver.control(ctx), name)
	complete := err == nil || errors.Is(err, dns.ErrNotFound) || errors.Is(err, dns.ErrNoData)
	resolver.mu.Lock()
	resolver.srv[normalize(name)] = srvEvidence{result.Records, complete, err}
	resolver.mu.Unlock()
	if err != nil && complete {
		return "", nil, &net.DNSError{Name: name, Err: err.Error(), IsNotFound: true}
	}
	if err != nil {
		return result.Canonical, result.Records, fmt.Errorf("resolve topology service: %w", err)
	}
	return result.Canonical, result.Records, nil
}

func (resolver *resolver) LookupHost(ctx context.Context, name string) ([]string, error) {
	result, err := resolver.client.LookupHost(resolver.control(ctx), name)
	if err == nil && len(result.Addresses) > resolver.limit {
		err = dns.ErrCapacity
	}
	complete := err == nil || errors.Is(err, dns.ErrNotFound) || errors.Is(err, dns.ErrNoData)
	resolver.mu.Lock()
	resolver.addresses[normalize(name)] = addressEvidence{result, complete, err}
	resolver.mu.Unlock()
	if err != nil {
		return nil, err
	}
	addresses := make([]string, 0, len(result.Addresses))
	for _, address := range result.Addresses {
		addresses = append(addresses, address.String())
	}
	return addresses, nil
}

func normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func validHost(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, value := range label {
			if (value < 'a' || value > 'z') && (value < '0' || value > '9') && value != '-' {
				return false
			}
		}
	}
	return true
}
