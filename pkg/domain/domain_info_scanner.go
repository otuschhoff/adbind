package domain

import (
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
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
		interval = 12 * time.Hour
	}

	d.domainInfoScanOnce.Do(func() {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			logging.Infof("[DOMAIN] Starting domain info scanner (interval=%s)", interval)
			d.refreshDomainInfo(interval, opts.EnableCLDAP)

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
	client := d.pickClient()
	if client == nil {
		return
	}

	targets := d.getDomainsForInfoLookup()
	if len(targets) == 0 {
		return
	}

	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Add(1)
		go func(t domainInfoTarget) {
			defer wg.Done()
			d.refreshDomainInfoForDomain(client, t, siteInterval, enableCLDAP)
		}(target)
	}
	wg.Wait()
}

func (d *Domain) refreshDomainInfoForDomain(client *ldapclient.ADClient, target domainInfoTarget, siteInterval time.Duration, enableCLDAP bool) {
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
	if target.joined {
		subnetDetect := func() {
			if ip, ipErr := getLocalIPv4(); ipErr == nil {
				if site, detectErr := client.DetectClientSiteBySubnet(ip); detectErr == nil {
					clientSite = site
				}
			}
		}

		if enableCLDAP {
			var localAddr string
			if hostname, hostErr := os.Hostname(); hostErr == nil {
				if addrs, lookupErr := dns.LookupHostCached(hostname); lookupErr == nil && len(addrs) > 0 {
					localAddr = addrs[0]
				}
			}
			_, site, cldapErr := client.GetClientSiteWithFallback(localAddr)
			if cldapErr == nil {
				clientSite = site
			}
			if clientSite == "" {
				subnetDetect()
			}
		} else {
			subnetDetect()
		}
	}

	if target.joined && clientSite != "" {
		ldapclient.SetDomainSitePreference(target.domain, clientSite)
		_ = client.OptimizeDNSServersForSite(clientSite)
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

func getLocalIPv4() (net.IP, error) {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	localAddr := conn.LocalAddr().(*net.UDPAddr)
	return localAddr.IP, nil
}
