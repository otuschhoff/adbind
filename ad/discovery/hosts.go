package discovery

import (
	"context"
	"strings"
	"sync"
)

// HostResolution is the result of resolving one host, independent of the
// outcomes for the other hosts in the batch.
type HostResolution struct {
	Addresses []string
	Err       error
}

// ResolveHosts resolves distinct case-insensitive hosts with at most eight
// concurrent lookups. Results are keyed by lowercase host. The lookup must
// honor ctx; ResolveHosts joins all lookups before returning, even on cancel.
func ResolveHosts(ctx context.Context, hosts []string, lookup func(context.Context, string) ([]string, error)) map[string]HostResolution {
	unique := dedupeHosts(hosts)
	results := make(map[string]HostResolution, len(unique))
	if len(unique) == 0 {
		return results
	}
	if err := hostResolvePrecheck(ctx, lookup); err != nil {
		for _, host := range unique {
			results[host] = HostResolution{Err: err}
		}
		return results
	}
	if len(unique) == 1 {
		addrs, err := lookup(ctx, unique[0])
		results[unique[0]] = HostResolution{Addresses: addrs, Err: err}
		return results
	}
	resolveHostsConcurrent(ctx, unique, lookup, results)
	return results
}

func dedupeHosts(hosts []string) []string {
	unique := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		key := strings.ToLower(host)
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			unique = append(unique, key)
		}
	}
	return unique
}

func hostResolvePrecheck(ctx context.Context, lookup func(context.Context, string) ([]string, error)) error {
	if ctx == nil || lookup == nil {
		return ErrInvalidOptions
	}
	return discoveryContextErr(ctx)
}

func resolveHostsConcurrent(ctx context.Context, unique []string, lookup func(context.Context, string) ([]string, error), results map[string]HostResolution) {
	var mu sync.Mutex
	var workers sync.WaitGroup
	jobs := make(chan string)
	const maxHostResolveWorkers = 8
	for range min(maxHostResolveWorkers, len(unique)) {
		workers.Go(func() {
			for host := range jobs {
				var result HostResolution
				if err := ctx.Err(); err != nil {
					result.Err = err
				} else {
					result.Addresses, result.Err = lookup(ctx, host)
				}
				mu.Lock()
				results[host] = result
				mu.Unlock()
			}
		})
	}
	for _, host := range unique {
		jobs <- host
	}
	close(jobs)
	workers.Wait()
}
