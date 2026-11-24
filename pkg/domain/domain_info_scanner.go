package domain

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

// DomainInfo contains cached domain metadata used by request handlers.
type DomainInfo struct {
	GUID          string
	GUIDFetched   bool
	Forest        string
	ForestFetched bool
	Sites         []string
	ClientSite    string
	SitesLastScan time.Time
}

// DomainInfoScannerOptions configures domain info refresh behavior.
type DomainInfoScannerOptions struct {
	SiteRefreshInterval time.Duration
	EnableCLDAP         bool
}

type domainInfoTarget struct {
	domain string
	online bool
	joined bool
}

// StartDomainInfoScanner starts periodic domain-info refresh owned by Domain.
func (d *Domain) StartDomainInfoScanner(opts DomainInfoScannerOptions) {
	if d == nil {
		return
	}
	d.startDomainInfoScanner(opts, d.refreshDomainInfo)
}

func (d *Domain) startDomainInfoScanner(opts DomainInfoScannerOptions, refresh func(context.Context, time.Duration, bool)) {
	if opts.SiteRefreshInterval <= 0 {
		opts.SiteRefreshInterval = 24 * time.Hour
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-d.stopCh:
		return
	default:
	}
	d.domainInfoScanOnce.Do(func() {
		d.wg.Go(func() { d.runDomainInfoScanner(opts, refresh) })
	})
}

func (d *Domain) runDomainInfoScanner(opts DomainInfoScannerOptions, refresh func(context.Context, time.Duration, bool)) {
	parent := d.lifecycleCtx
	if d.requestCtx != nil || parent == nil {
		parent = d.queryContext()
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if d.requestCtx != nil && d.lifecycleCtx != nil {
		stop := context.AfterFunc(d.lifecycleCtx, cancel)
		defer stop()
		if d.lifecycleCtx.Err() != nil {
			return
		}
	}
	interval := opts.SiteRefreshInterval
	if ctx.Err() != nil {
		return
	}
	logging.Infof("[DOMAIN] Starting domain info scanner (interval=%s)", interval)
	defer logging.Infof("[DOMAIN] Stopping domain info scanner")
	refresh(ctx, interval, opts.EnableCLDAP)
	if ctx.Err() != nil {
		return
	}
	logging.Infof("[DOMAIN] Initial domain info scan completed (domain=%s)", d.dnsDomain)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for d.waitForDomainInfoScan(ctx, ticker.C) {
		refresh(ctx, interval, opts.EnableCLDAP)
	}
}

func (d *Domain) waitForDomainInfoScan(ctx context.Context, ticks <-chan time.Time) bool {
	select {
	case <-ticks:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	case <-d.stopCh:
		return false
	}
}

// DomainInfoSnapshot returns cached metadata for a domain key.
func (d *Domain) DomainInfoSnapshot(domain string) (DomainInfo, bool) {
	if d == nil {
		return DomainInfo{}, false
	}
	key := normalizeDomainKey(domain)
	if key == "" {
		return DomainInfo{}, false
	}

	d.domainInfoCacheMu.RLock()
	defer d.domainInfoCacheMu.RUnlock()
	info, ok := d.domainInfoCache[key]
	if !ok || info == nil {
		return DomainInfo{}, false
	}

	snapshot := *info
	snapshot.Sites = append([]string(nil), info.Sites...)
	return snapshot, true
}

// UpsertDomainInfo stores domain metadata in the domain cache.
func (d *Domain) UpsertDomainInfo(domain string, info DomainInfo) {
	if d == nil {
		return
	}
	key := normalizeDomainKey(domain)
	if key == "" {
		return
	}

	copyInfo := info
	copyInfo.Sites = append([]string(nil), info.Sites...)

	d.domainInfoCacheMu.Lock()
	d.domainInfoCache[key] = &copyInfo
	d.domainInfoCacheMu.Unlock()
}

func (d *Domain) refreshDomainInfo(ctx context.Context, siteInterval time.Duration, enableCLDAP bool) {
	if ctx.Err() != nil {
		return
	}
	client, release := d.pickClient()
	defer release()
	if client == nil {
		return
	}
	client = client.WithContext(ctx)

	targets := d.getDomainsForInfoLookup()
	if len(targets) == 0 {
		return
	}

	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Add(1)
		go func(t domainInfoTarget) {
			defer wg.Done()
			d.refreshDomainInfoForDomain(ctx, client, t, siteInterval, enableCLDAP)
		}(target)
	}
	wg.Wait()
}

func (d *Domain) refreshDomainInfoForest(ctx context.Context, client *ldapclient.ADClient, key string, target domainInfoTarget) {
	forest, err := client.GetForestName()
	if err != nil {
		return
	}
	if !target.joined && (forest == "" || !strings.HasSuffix(strings.ToLower(target.domain), strings.ToLower(forest))) {
		forest = target.domain
	}
	if forest == "" {
		return
	}
	d.updateDomainInfo(ctx, key, func(info *DomainInfo) {
		info.Forest = forest
		info.ForestFetched = true
	})
}

func detectDomainInfoSite(ctx context.Context, client *ldapclient.ADClient, enableCLDAP bool) (string, string, bool) {
	matchedIP := ""
	if enableCLDAP {
		site, localAddr := detectDomainInfoCLDAPSite(client)
		if ctx.Err() != nil {
			return "", "", true
		}
		if site != "" {
			return site, localAddr, false
		}
		matchedIP = localAddr
	}
	ip, err := netutil.GetLocalIPv4()
	if err != nil {
		return "", matchedIP, false
	}
	site, err := client.DetectClientSiteBySubnet(ip)
	if err != nil {
		return "", matchedIP, false
	}
	return site, ip.String(), false
}

func detectDomainInfoCLDAPSite(client *ldapclient.ADClient) (string, string) {
	localAddr := ""
	if localIP, err := netutil.GetLocalIPv4(); err == nil {
		localAddr = localIP.String()
	}
	_, site, err := client.GetClientSiteWithFallback(localAddr)
	if err != nil {
		return "", ""
	}
	return site, localAddr
}

func (d *Domain) refreshDomainInfoForDomain(ctx context.Context, client *ldapclient.ADClient, target domainInfoTarget, siteInterval time.Duration, enableCLDAP bool) {
	if ctx.Err() != nil {
		return
	}
	key := normalizeDomainKey(target.domain)
	if key == "" {
		return
	}

	snapshot, _ := d.DomainInfoSnapshot(key)

	if !snapshot.GUIDFetched {
		d.refreshDomainInfoGUID(ctx, client, key, target)
	}

	if !snapshot.ForestFetched {
		d.refreshDomainInfoForest(ctx, client, key, target)
	}

	if !target.online || !snapshot.SitesLastScan.IsZero() && time.Since(snapshot.SitesLastScan) < siteInterval {
		return
	}
	d.refreshDomainInfoSites(ctx, client, key, target, enableCLDAP)
}

func (d *Domain) refreshDomainInfoGUID(ctx context.Context, client *ldapclient.ADClient, key string, target domainInfoTarget) {
	var guid string
	var err error
	if target.joined {
		guid, err = client.GetDomainGUID(target.domain)
	} else {
		guid, err = client.GetTrustedDomainGUID(target.domain)
	}
	if err != nil {
		return
	}
	d.updateDomainInfo(ctx, key, func(info *DomainInfo) {
		info.GUID = guid
		info.GUIDFetched = true
	})
}

func (d *Domain) refreshDomainInfoSites(ctx context.Context, client *ldapclient.ADClient, key string, target domainInfoTarget, enableCLDAP bool) {
	var sites []string
	var err error
	if target.joined {
		sites, err = client.ListSites()
	} else {
		sites, err = client.GetTrustedDomainSites(target.domain)
	}
	if err != nil {
		return
	}

	var clientSite, matchedIP string
	if target.joined {
		var canceled bool
		clientSite, matchedIP, canceled = detectDomainInfoSite(ctx, client, enableCLDAP)
		if canceled {
			return
		}
	}

	if target.joined && clientSite != "" {
		siteCtx, cancel := context.WithTimeout(ctx, dns.LookupTimeout)
		defer cancel()
		if err := dcrouter.RefreshSitePreference(siteCtx, target.domain, clientSite, matchedIP); err != nil {
			logging.Debugf("[DOMAIN] Site routing refresh for %s: %v", target.domain, err)
		}
		if err := client.OptimizeDNSServersForSiteContext(siteCtx, clientSite); err != nil {
			logging.Debugf("[DOMAIN] Site DNS optimization for %s: %v", target.domain, err)
		}
		ctx = siteCtx
	}

	if ctx.Err() != nil {
		return
	}
	updatedAt := time.Now().UTC()
	d.updateDomainInfo(ctx, key, func(info *DomainInfo) {
		info.Sites = sites
		info.ClientSite = clientSite
		info.SitesLastScan = updatedAt
	})
}

func (d *Domain) getDomainsForInfoLookup() []domainInfoTarget {
	seen := make(map[string]domainInfoTarget)
	if d.dnsDomain != "" {
		key := normalizeDomainKey(d.dnsDomain)
		seen[key] = domainInfoTarget{domain: d.dnsDomain, online: true, joined: true}
	}

	for _, td := range d.TrustedDomainsSnapshot() {
		if td.DNSDomain == "" {
			continue
		}
		key := normalizeDomainKey(td.DNSDomain)
		if existing, ok := seen[key]; ok {
			existing.online = existing.online || td.Online
			seen[key] = existing
			continue
		}
		seen[key] = domainInfoTarget{domain: td.DNSDomain, online: td.Online, joined: false}
	}

	result := make([]domainInfoTarget, 0, len(seen))
	for _, target := range seen {
		result = append(result, target)
	}
	return result
}

func (d *Domain) updateDomainInfo(ctx context.Context, domainKey string, update func(*DomainInfo)) {
	d.domainInfoCacheMu.Lock()
	defer d.domainInfoCacheMu.Unlock()

	if ctx.Err() != nil {
		return
	}
	info, ok := d.domainInfoCache[domainKey]
	if !ok || info == nil {
		info = &DomainInfo{}
		d.domainInfoCache[domainKey] = info
	}
	update(info)
}
