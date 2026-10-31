package domain

import (
	"context"
	"strings"
	"sync"
	"time"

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
	interval := opts.SiteRefreshInterval
	if interval <= 0 {
		interval = 24 * time.Hour
	}

	d.domainInfoScanOnce.Do(func() {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			logging.Infof("[DOMAIN] Starting domain info scanner (interval=%s)", interval)
			d.refreshDomainInfo(interval, opts.EnableCLDAP)
			logging.Infof("[DOMAIN] Initial domain info scan completed (domain=%s)", d.dnsDomain)

			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					d.refreshDomainInfo(interval, opts.EnableCLDAP)
				case <-d.stopCh:
					logging.Infof("[DOMAIN] Stopping domain info scanner")
					return
				}
			}
		}()
	})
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

func (d *Domain) refreshDomainInfo(siteInterval time.Duration, enableCLDAP bool) {
	client, release := d.pickClient()
	defer release()
	if client == nil {
		return
	}
	ctx, cancel := context.WithCancel(d.queryContext())
	defer cancel()
	if d.lifecycleCtx != nil {
		stop := context.AfterFunc(d.lifecycleCtx, cancel)
		defer stop()
	}
	if ctx.Err() != nil {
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
		var guid string
		var err error
		if target.joined {
			guid, err = client.GetDomainGUID(target.domain)
		} else {
			guid, err = client.GetTrustedDomainGUID(target.domain)
		}
		if err == nil {
			d.updateDomainInfo(key, func(info *DomainInfo) {
				info.GUID = guid
				info.GUIDFetched = true
			})
		}
	}

	if !snapshot.ForestFetched {
		forest := ""
		if target.joined {
			if localForest, err := client.GetForestName(); err == nil {
				forest = localForest
			}
		} else {
			if localForest, err := client.GetForestName(); err == nil {
				if localForest != "" && strings.HasSuffix(strings.ToLower(target.domain), strings.ToLower(localForest)) {
					forest = localForest
				} else {
					forest = target.domain
				}
			}
		}
		if forest != "" {
			d.updateDomainInfo(key, func(info *DomainInfo) {
				info.Forest = forest
				info.ForestFetched = true
			})
		}
	}

	if !target.online {
		return
	}
	if !snapshot.SitesLastScan.IsZero() && time.Since(snapshot.SitesLastScan) < siteInterval {
		return
	}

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

	clientSite := ""
	matchedIP := ""
	if target.joined {
		subnetDetect := func() {
			if ip, ipErr := netutil.GetLocalIPv4(); ipErr == nil {
				if site, detectErr := client.DetectClientSiteBySubnet(ip); detectErr == nil {
					clientSite = site
					matchedIP = ip.String()
				}
			}
		}

		if enableCLDAP {
			var localAddr string
			if localIP, ipErr := netutil.GetLocalIPv4(); ipErr == nil {
				localAddr = localIP.String()
			}
			_, site, cldapErr := client.GetClientSiteWithFallback(localAddr)
			if ctx.Err() != nil {
				return
			}
			if cldapErr == nil {
				clientSite = site
				matchedIP = localAddr
			}
			if clientSite == "" {
				subnetDetect()
			}
		} else {
			subnetDetect()
		}
	}

	if target.joined && clientSite != "" {
		ldapclient.SetDomainSitePreferenceWithMatchedIP(target.domain, clientSite, matchedIP)
		_ = client.OptimizeDNSServersForSite(clientSite)
	}

	if ctx.Err() != nil {
		return
	}
	updatedAt := time.Now().UTC()
	d.updateDomainInfo(key, func(info *DomainInfo) {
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

func (d *Domain) updateDomainInfo(domainKey string, update func(*DomainInfo)) {
	d.domainInfoCacheMu.Lock()
	defer d.domainInfoCacheMu.Unlock()

	info, ok := d.domainInfoCache[domainKey]
	if !ok || info == nil {
		info = &DomainInfo{}
		d.domainInfoCache[domainKey] = info
	}
	update(info)
}
