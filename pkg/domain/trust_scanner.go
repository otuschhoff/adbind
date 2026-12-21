package domain

import (
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/internal/domainname"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

// StartTrustDomainScanner starts periodic trusted-domain refresh owned by Domain.
func (d *Domain) StartTrustDomainScanner(rescanInterval time.Duration) {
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

	d.trustScanOnce.Do(func() {
		d.wg.Go(func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					d.errorf("[DOMAIN] trust domain scanner panicked: %v", recovered)
				}
			}()
			d.infof("[DOMAIN] Starting trust domain scanner (interval=%s)", rescanInterval)
			d.RefreshTrustedDomains()
			d.infof("[DOMAIN] Initial trust domain scan completed (domain=%s)", d.dnsDomain)

			ticker := time.NewTicker(rescanInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					d.RefreshTrustedDomains()
				case <-d.stopCh:
					d.infof("[DOMAIN] Stopping trust domain scanner")
					return
				}
			}
		})
	})
}

// TrustedDomainsSnapshot returns a copy of the latest trusted-domain scan result.
func (d *Domain) TrustedDomainsSnapshot() []ldapclient.TrustedDomainInfo {
	if d == nil {
		return nil
	}
	d.trustCacheMu.RLock()
	defer d.trustCacheMu.RUnlock()

	return slices.Clone(d.trustDomainCache)
}

// UpsertTrustedDomains stores trusted-domain entries in the domain cache.
func (d *Domain) UpsertTrustedDomains(entries []ldapclient.TrustedDomainInfo) {
	if d == nil {
		return
	}

	copyEntries := slices.Clone(entries)

	d.trustCacheMu.Lock()
	d.trustDomainCache = copyEntries
	d.trustDomainAt = time.Now().UTC()
	d.trustCacheMu.Unlock()
}

// TrustedDomainsLastScan returns the timestamp of the most recent trusted-domain scan.
func (d *Domain) TrustedDomainsLastScan() time.Time {
	if d == nil {
		return time.Time{}
	}
	d.trustCacheMu.RLock()
	defer d.trustCacheMu.RUnlock()
	return d.trustDomainAt
}

// NormalizeDomainForLookup resolves a requested domain name to the canonical DNS key.
// It uses the joined domain, the configured NetBIOS override, and trusted-domain snapshots.
func (d *Domain) NormalizeDomainForLookup(domainRequested, netbiosName string) string {
	trimmed := strings.TrimSpace(domainRequested)
	if trimmed == "" {
		if d == nil {
			return ""
		}
		return domainname.Normalize(d.dnsDomain)
	}

	if d == nil || strings.Contains(trimmed, ".") {
		return domainname.Normalize(trimmed)
	}
	if strings.EqualFold(trimmed, d.dnsDomain) || netbiosName != "" && strings.EqualFold(trimmed, netbiosName) {
		return domainname.Normalize(d.dnsDomain)
	}
	for _, td := range d.TrustedDomainsSnapshot() {
		netbiosMatch := strings.EqualFold(trimmed, td.Domain) && td.DNSDomain != ""
		if netbiosMatch || strings.EqualFold(trimmed, td.DNSDomain) {
			return domainname.Normalize(td.DNSDomain)
		}
	}

	return domainname.Normalize(trimmed)
}

func (d *Domain) localTrustSID(hostname, override string) string {
	if sid := strings.TrimSpace(override); sid != "" {
		return sid
	}
	if sid, err := d.GetComputerSID(hostname); err == nil {
		return sid
	}
	return ""
}

// RefreshTrustedDomains performs one trusted-domain refresh cycle. Concurrent
// callers coalesce onto the in-flight scan while honoring stopCh.
func (d *Domain) RefreshTrustedDomains() {
	if d == nil {
		return
	}
	releaseSlot, leader := acquireScanSlot(&d.trustDomainScanMu, &d.trustDomainWait, d.stopCh)
	if !leader {
		return
	}
	defer releaseSlot()

	client, release := d.pickClient()
	if client == nil {
		return
	}

	previous := d.TrustedDomainsSnapshot()
	trusted, err := client.ListTrustedDomains()
	release()
	if err != nil {
		d.infof("[DOMAIN] Failed trusted-domain refresh for %s: %v", d.dnsDomain, err)
		return
	}

	if len(trusted) > 0 {
		workers := min(len(trusted), maxDCScanWorkers)
		var nextIdx atomic.Int64
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				for idx := int(nextIdx.Add(1) - 1); idx < len(trusted); idx = int(nextIdx.Add(1) - 1) {
					trusted[idx].Online = isDomainOnline(d.stopCh, trusted[idx].DNSDomain)
				}
			})
		}
		wg.Wait()
	}

	d.trustCacheMu.Lock()
	d.trustDomainCache = trusted
	d.trustDomainAt = time.Now().UTC()
	d.trustCacheMu.Unlock()

	d.warmupNewTrustedDomains(previous, trusted)
}

func (d *Domain) warmupNewTrustedDomains(previous, current []ldapclient.TrustedDomainInfo) {
	if d.cfg.IsolatedKerberos {
		return
	}

	known := make(map[string]struct{}, len(previous))
	for _, td := range previous {
		if key := domainname.Normalize(td.DNSDomain); key != "" {
			known[key] = struct{}{}
		}
	}

	for _, td := range current {
		domain := domainname.Normalize(td.DNSDomain)
		if domain == "" {
			continue
		}
		if _, existed := known[domain]; existed {
			continue
		}
		if _, alreadyStarted := d.trustedWarmups.LoadOrStore(domain, struct{}{}); alreadyStarted {
			continue
		}
		d.spawnTrustedWarmup(domain)
	}
}

func (d *Domain) spawnTrustedWarmup(domain string) {
	d.mu.Lock()
	select {
	case <-d.stopCh:
		d.mu.Unlock()
		return
	default:
	}
	d.logger.Infof("[DOMAIN] New trusted domain discovered: %s (starting warmup)", domain)
	d.wg.Go(func() {
		client, release := d.pickClient()
		if client == nil {
			return
		}
		defer release()
		client.WarmupTrustedDomain(domain)
	})
	d.mu.Unlock()
}

// ListTrustedDomainsForWinbind returns trusted-domain entries in the order used by
// the winbind LIST_TRUSTDOM response. The handler only serializes these entries.
func (d *Domain) ListTrustedDomainsForWinbind(netbiosOverride, localSIDOverride string) []ldapclient.TrustedDomainInfo {
	if d == nil {
		return nil
	}

	netbiosName := strings.TrimSpace(netbiosOverride)
	if netbiosName == "" {
		if name, err := d.GetNetbiosName(); err == nil {
			netbiosName = strings.TrimSpace(name)
		}
	}
	domainSID := ""
	if sid, err := d.GetDomainSID(); err == nil {
		domainSID = strings.TrimSpace(string(sid))
	}

	entries := d.localWinbindTrustEntries(netbiosName, domainSID, localSIDOverride)
	var onlineTrusted, offlineTrusted []ldapclient.TrustedDomainInfo
	for _, domain := range d.TrustedDomainsSnapshot() {
		if netbiosName != "" {
			domain.TrustType = normalizeRoutedTrustType(domain.TrustType, netbiosName)
		}
		if domain.Online {
			onlineTrusted = append(onlineTrusted, domain)
		} else {
			offlineTrusted = append(offlineTrusted, domain)
		}
	}
	entries = append(entries, onlineTrusted...)
	entries = append(entries, offlineTrusted...)
	return entries
}

func (d *Domain) localWinbindTrustEntries(netbiosName, domainSID, localSIDOverride string) []ldapclient.TrustedDomainInfo {
	entries := make([]ldapclient.TrustedDomainInfo, 0, 8)
	entries = append(entries, ldapclient.TrustedDomainInfo{
		Domain: "BUILTIN", SID: "S-1-5-32", TrustType: "Local", Online: true,
	})
	if hostname, err := os.Hostname(); err == nil && hostname != "" {
		if idx := strings.Index(hostname, "."); idx != -1 {
			hostname = hostname[:idx]
		}
		hostname = strings.ToUpper(hostname)
		entries = append(entries, ldapclient.TrustedDomainInfo{
			Domain: hostname, SID: d.localTrustSID(hostname, localSIDOverride),
			TrustType: "Local", Forest: true, Online: true,
		})
	}
	entries = append(entries, ldapclient.TrustedDomainInfo{
		Domain: netbiosName, DNSDomain: d.dnsDomain, SID: domainSID,
		TrustType: "Workstation", Inbound: true, Online: true,
	})
	return entries
}

func normalizeRoutedTrustType(trustType string, netbiosName string) string {
	const prefix = "Routed (via "
	if netbiosName == "" {
		return trustType
	}
	if strings.HasPrefix(trustType, prefix) && strings.HasSuffix(trustType, ")") {
		return fmt.Sprintf("Routed (via %s)", netbiosName)
	}
	return trustType
}

func isDomainOnline(stopCh <-chan struct{}, dnsDomain string) bool {
	if dnsDomain == "" {
		return true
	}

	ctx, cancel := newStopAwareTimeout(stopCh, dcLookupTimeout)
	defer cancel()
	if ctx.Err() != nil {
		return false
	}

	service := "_ldap._tcp.dc._msdcs." + dnsDomain
	resolver := &net.Resolver{}
	_, addrs, err := resolver.LookupSRV(ctx, "", "", service)
	return err == nil && len(addrs) > 0
}
