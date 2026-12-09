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
	unique := make([]string, 0, len(hosts))
	seen := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		key := strings.ToLower(host)
		if !seen[key] {
			seen[key] = true
			unique = append(unique, key)
		}
	}
	results := make(map[string]HostResolution, len(unique))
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
	return results
}
