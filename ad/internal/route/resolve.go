package route

import (
	"context"
	"strings"
	"sync"
)

const hostResolveConcurrency = 8

// HostResult contains host resolution data used for route selection.
type HostResult struct {
	Addresses []string
	Err       error
}

// ResolveHosts joins a fixed-size pool, including on cancellation. Resolvers
// must honor ctx; errors remain attributable to their individual host.
func ResolveHosts(ctx context.Context, hosts []string, resolve func(context.Context, string) ([]string, error)) map[string]HostResult {
	unique := make([]string, 0, len(hosts))
	seen := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		key := strings.ToLower(host)
		if !seen[key] {
			seen[key] = true
			unique = append(unique, key)
		}
	}
	results := make(map[string]HostResult, len(unique))
	var mu sync.Mutex
	var workers sync.WaitGroup
	jobs := make(chan string)
	for range min(hostResolveConcurrency, len(unique)) {
		workers.Go(func() {
			for host := range jobs {
				var result HostResult
				if err := ctx.Err(); err != nil {
					result.Err = err
				} else {
					result.Addresses, result.Err = resolve(ctx, host)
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
