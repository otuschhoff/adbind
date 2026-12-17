package domain

import (
	"cmp"
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdkdiscovery "github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/internal/domainname"
	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/stats"
)

const (
	defaultDCRescanInterval = 60 * time.Minute
	maxDCScanWorkers        = 8
	dcLookupTimeout         = 5 * time.Second
)

// CachedDC is a normalized DC cache entry for winbind handler lookups.
type CachedDC struct {
	Name string
	IP   string
}

// StartDomainDCScanner starts periodic DC discovery/cache refresh owned by Domain.
func (d *Domain) StartDomainDCScanner(rescanInterval time.Duration) {
	if d == nil {
		return
	}
	if rescanInterval <= 0 {
		rescanInterval = defaultDCRescanInterval
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-d.stopCh:
		return
	default:
	}

	d.dcScanOnce.Do(func() {
		d.wg.Go(func() {
			d.logger.Infof("[DOMAIN] Starting DC lookup scanner (interval=%s)", rescanInterval)
			d.RefreshDomainDCs()
			d.logger.Infof("[DOMAIN] Initial DC lookup scan completed (domain=%s)", d.dnsDomain)

			ticker := time.NewTicker(rescanInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					d.RefreshDomainDCs()
				case <-d.stopCh:
					d.logger.Infof("[DOMAIN] Stopping DC lookup scanner")
					return
				}
			}
		})
	})
}

// RefreshDomainDCs performs one DC lookup/cache refresh cycle. Concurrent
// callers coalesce onto the in-flight scan.
func (d *Domain) RefreshDomainDCs() {
	if d == nil {
		return
	}
	release, leader := d.acquireDCScanSlot()
	if !leader {
		return
	}
	defer release()

	domains := d.getDomainsForDCLookup()
	if len(domains) == 0 {
		return
	}

	oldCache := d.copyDCCache()
	discoveredByIdx := make([][]CachedDC, len(domains))
	workers := min(len(domains), maxDCScanWorkers)
	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for idx := int(nextIdx.Add(1) - 1); idx < len(domains); idx = int(nextIdx.Add(1) - 1) {
				discoveredByIdx[idx] = lookupDomainDCs(d.stopCh, domains[idx], d.cfg.Observe)
			}
		})
	}
	wg.Wait()

	newCache := make(map[string][]CachedDC, len(domains))
	for i, domain := range domains {
		if dcs := discoveredByIdx[i]; len(dcs) > 0 {
			newCache[domain] = dcs
		} else {
			newCache[domain] = oldCache[domain]
		}
	}

	d.dcCacheMu.Lock()
	d.dcCache = newCache
	d.dcCacheAt = time.Now().UTC()
	d.dcCacheMu.Unlock()

	d.updateDCRouters(oldCache, newCache, domains)
}

func (d *Domain) acquireDCScanSlot() (func(), bool) {
	return acquireScanSlot(&d.dcScanMu, &d.dcScanWait, d.stopCh)
}

func acquireScanSlot(mu *sync.Mutex, waitPtr *chan struct{}, stopCh <-chan struct{}) (func(), bool) {
	mu.Lock()
	if wait := *waitPtr; wait != nil {
		mu.Unlock()
		if stopCh != nil {
			select {
			case <-wait:
			case <-stopCh:
			}
		} else {
			<-wait
		}
		return nil, false
	}
	wait := make(chan struct{})
	*waitPtr = wait
	mu.Unlock()
	return func() {
		mu.Lock()
		*waitPtr = nil
		mu.Unlock()
		close(wait)
	}, true
}

// DCSnapshot returns a copy of cached DCs for the requested domain.
func (d *Domain) DCSnapshot(domain string) []CachedDC {
	if d == nil {
		return nil
	}
	domain = domainname.Normalize(domain)
	if domain == "" {
		return nil
	}

	d.dcCacheMu.RLock()
	defer d.dcCacheMu.RUnlock()
	entries := d.dcCache[domain]
	result := make([]CachedDC, len(entries))
	copy(result, entries)
	return result
}

// GetDCs returns cached DCs for a request domain, applying domain normalization and fallback.
func (d *Domain) GetDCs(domainRequested, netbiosName string) []CachedDC {
	if d == nil {
		return nil
	}

	lookupDomain := d.NormalizeDomainForLookup(domainRequested, netbiosName)
	if lookupDomain == "" {
		return nil
	}

	if dcs := d.DCSnapshot(lookupDomain); len(dcs) > 0 {
		sortCachedDCsByRating(dcs, d.cfg.Metrics)
		return dcs
	}

	primaryDomain := domainname.Normalize(d.dnsDomain)
	if primaryDomain != "" && primaryDomain != lookupDomain {
		dcs := d.DCSnapshot(primaryDomain)
		sortCachedDCsByRating(dcs, d.cfg.Metrics)
		return dcs
	}

	return nil
}

func sortCachedDCsByRating(dcs []CachedDC, metrics *stats.Collector) {
	if len(dcs) < 2 {
		return
	}
	slices.SortStableFunc(dcs, func(left, right CachedDC) int {
		leftScore, leftOK := metrics.DCRatingScore(left.Name)
		if !leftOK && left.IP != "" {
			leftScore, leftOK = metrics.DCRatingScore(left.IP)
		}
		rightScore, rightOK := metrics.DCRatingScore(right.Name)
		if !rightOK && right.IP != "" {
			rightScore, rightOK = metrics.DCRatingScore(right.IP)
		}

		if leftOK && rightOK {
			return cmp.Compare(leftScore, rightScore)
		}
		if leftOK != rightOK {
			if leftOK {
				return -1
			}
			return 1
		}
		return 0
	})
}

// UpsertDomainDCs stores DC entries in the domain cache for the given domain.
func (d *Domain) UpsertDomainDCs(domain string, entries []CachedDC) {
	if d == nil {
		return
	}
	key := domainname.Normalize(domain)
	if key == "" {
		return
	}

	copyEntries := slices.Clone(entries)

	d.dcCacheMu.Lock()
	d.dcCache[key] = copyEntries
	d.dcCacheAt = time.Now().UTC()
	d.dcCacheMu.Unlock()
}

func (d *Domain) getDomainsForDCLookup() []string {
	domainSet := make(map[string]struct{})
	if d.dnsDomain != "" {
		domainSet[domainname.Normalize(d.dnsDomain)] = struct{}{}
	}
	for _, td := range d.TrustedDomainsSnapshot() {
		if td.DNSDomain == "" {
			continue
		}
		domainSet[domainname.Normalize(td.DNSDomain)] = struct{}{}
	}
	result := make([]string, 0, len(domainSet))
	for domain := range domainSet {
		result = append(result, domain)
	}
	slices.Sort(result)
	return result
}

func (d *Domain) copyDCCache() map[string][]CachedDC {
	d.dcCacheMu.RLock()
	defer d.dcCacheMu.RUnlock()

	result := make(map[string][]CachedDC, len(d.dcCache))
	for domain, entries := range d.dcCache {
		if len(entries) == 0 {
			result[domain] = nil
			continue
		}
		copyEntries := make([]CachedDC, len(entries))
		copy(copyEntries, entries)
		result[domain] = copyEntries
	}
	return result
}

func (d *Domain) updateDCRouters(oldCache, newCache map[string][]CachedDC, domains []string) {
	for _, domain := range domains {
		newDCs := newCache[domain]
		if len(newDCs) == 0 {
			continue
		}

		router := d.cfg.Routing.GetDomainRouter(domain)
		srvAddrs := make([]*net.SRV, 0, len(newDCs))
		for _, dc := range newDCs {
			srvAddrs = append(srvAddrs, &net.SRV{Target: dc.Name + ".", Port: serviceport.LDAP})
		}

		dcrouter.UpdateDomainSRV(d.logger, router, srvAddrs, func(host string) ([]string, error) {
			for _, dc := range newDCs {
				if strings.EqualFold(dc.Name, host) {
					return []string{dc.IP}, nil
				}
			}
			return nil, nil
		}, d.cfg.Resolver)

		oldDCs := oldCache[domain]
		if dcSetChanged(oldDCs, newDCs) {
			d.logger.Infof("[DOMAIN] DC set changed for %s: was %d now %d", domain, len(oldDCs), len(newDCs))
		}
	}
}

func dcSetChanged(oldDCs, newDCs []CachedDC) bool {
	if len(oldDCs) != len(newDCs) {
		return true
	}

	oldMap := make(map[string]string, len(oldDCs))
	for _, dc := range oldDCs {
		oldMap[strings.ToLower(dc.Name)] = strings.ToLower(dc.IP)
	}
	for _, dc := range newDCs {
		oldIP, exists := oldMap[strings.ToLower(dc.Name)]
		if !exists || !strings.EqualFold(oldIP, dc.IP) {
			return true
		}
	}
	return false
}

type systemDiscoveryResolver struct {
	resolver *net.Resolver
}

func (r systemDiscoveryResolver) LookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	return r.resolver.LookupSRV(ctx, "", "", name) //nolint:wrapcheck // SDK discovery classifies raw resolver errors.
}

func (r systemDiscoveryResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return r.resolver.LookupHost(ctx, host) //nolint:wrapcheck // SDK discovery classifies raw resolver errors.
}

func lookupDomainDCs(stopCh <-chan struct{}, domain string, hooks observe.Hooks) []CachedDC {
	if domain == "" {
		return nil
	}
	ctx, cancel := newStopAwareTimeout(stopCh, dcLookupTimeout)
	defer cancel()
	if ctx.Err() != nil {
		return nil
	}

	locator, err := sdkdiscovery.New(sdkdiscovery.Options{
		Domain:   domain,
		Resolver: systemDiscoveryResolver{resolver: &net.Resolver{}},
		Hooks:    hooks,
	})
	if err != nil {
		return nil
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), time.Second)
		_ = locator.Close(closeCtx)
		closeCancel()
	}()

	discovered, err := locator.Locate(ctx, sdkdiscovery.Request{Role: sdkdiscovery.RoleLDAP})
	if err != nil || len(discovered.Candidates) == 0 {
		return nil
	}

	result := make([]CachedDC, 0, len(discovered.Candidates))
	for _, candidate := range discovered.Candidates {
		if candidate.FQDN == "" || len(candidate.Addresses) == 0 {
			continue
		}
		result = append(result, CachedDC{
			Name: candidate.FQDN,
			IP:   preferredEndpointAddress(candidate.Addresses).String(),
		})
	}
	if len(result) == 0 {
		return nil
	}
	slices.SortFunc(result, func(a, b CachedDC) int {
		return compareFoldDomainASCII(a.Name, b.Name)
	})
	return result
}

func newStopAwareTimeout(stopCh <-chan struct{}, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	if stopCh == nil {
		return ctx, cancel
	}
	select {
	case <-stopCh:
		cancel()
		return ctx, cancel
	default:
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-stopCh:
			cancel()
		case <-done:
		}
	}()
	return ctx, func() {
		close(done)
		cancel()
	}
}

func compareFoldDomainASCII(a, b string) int {
	n := min(len(a), len(b))
	for i := range n {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return cmp.Compare(ca, cb)
		}
	}
	return cmp.Compare(len(a), len(b))
}

func preferredEndpointAddress(addrs []netip.Addr) netip.Addr {
	for _, addr := range addrs {
		if addr.Is4() {
			return addr
		}
	}
	return addrs[0]
}
