package domain

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
)

// StartTrustDomainScanner starts periodic trusted-domain refresh owned by Domain.
func (d *Domain) StartTrustDomainScanner(rescanInterval time.Duration) {
	if d == nil {
		return
	}
	if rescanInterval <= 0 {
		rescanInterval = 60 * time.Minute
	}

	d.trustScanOnce.Do(func() {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			logging.Infof("[DOMAIN] Starting trust domain scanner (interval=%s)", rescanInterval)
			d.RefreshTrustedDomains()
			logging.Infof("[DOMAIN] Initial trust domain scan completed (domain=%s)", d.dnsDomain)

			ticker := time.NewTicker(rescanInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					d.RefreshTrustedDomains()
				case <-d.stopCh:
					logging.Infof("[DOMAIN] Stopping trust domain scanner")
					return
				}
			}
		}()
	})
}

// TrustedDomainsSnapshot returns a copy of the latest trusted-domain scan result.
func (d *Domain) TrustedDomainsSnapshot() []ldapclient.TrustedDomainInfo {
	if d == nil {
		return nil
	}
	d.trustCacheMu.RLock()
	defer d.trustCacheMu.RUnlock()

	result := make([]ldapclient.TrustedDomainInfo, len(d.trustDomainCache))
	copy(result, d.trustDomainCache)
	return result
}

// UpsertTrustedDomains stores trusted-domain entries in the domain cache.
func (d *Domain) UpsertTrustedDomains(entries []ldapclient.TrustedDomainInfo) {
	if d == nil {
		return
	}

	copyEntries := make([]ldapclient.TrustedDomainInfo, len(entries))
	copy(copyEntries, entries)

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
		return normalizeDomainKey(d.dnsDomain)
	}

	if strings.Contains(trimmed, ".") {
		return normalizeDomainKey(trimmed)
	}

	if d != nil {
		if strings.EqualFold(trimmed, d.dnsDomain) {
			return normalizeDomainKey(d.dnsDomain)
		}
		if netbiosName != "" && strings.EqualFold(trimmed, netbiosName) {
			return normalizeDomainKey(d.dnsDomain)
		}

		for _, td := range d.TrustedDomainsSnapshot() {
			if strings.EqualFold(trimmed, td.Domain) && td.DNSDomain != "" {
				return normalizeDomainKey(td.DNSDomain)
			}
			if strings.EqualFold(trimmed, td.DNSDomain) {
				return normalizeDomainKey(td.DNSDomain)
			}
		}
	}

	return normalizeDomainKey(trimmed)
}

// RefreshTrustedDomains performs one trusted-domain refresh cycle.
func (d *Domain) RefreshTrustedDomains() {
	if d == nil {
		return
	}

	d.trustDomainScanMu.Lock()
	if d.trustDomainBusy {
		for d.trustDomainBusy {
			d.trustDomainCond.Wait()
		}
		d.trustDomainScanMu.Unlock()
		return
	}
	d.trustDomainBusy = true
	d.trustDomainScanMu.Unlock()
	defer func() {
		d.trustDomainScanMu.Lock()
		d.trustDomainBusy = false
		d.trustDomainScanMu.Unlock()
		d.trustDomainCond.Broadcast()
	}()

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return
	}

	previous := d.TrustedDomainsSnapshot()
	trusted, err := client.ListTrustedDomains()
	if err != nil {
		logging.Infof("[DOMAIN] Failed trusted-domain refresh for %s: %v", d.dnsDomain, err)
		return
	}

	var wg sync.WaitGroup
	for i := range trusted {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			trusted[idx].Online = isDomainOnline(trusted[idx].DNSDomain)
		}(i)
	}
	wg.Wait()

	d.trustCacheMu.Lock()
	d.trustDomainCache = trusted
	d.trustDomainAt = time.Now().UTC()
	d.trustCacheMu.Unlock()

	d.warmupNewTrustedDomains(client, previous, trusted)
}

func (d *Domain) warmupNewTrustedDomains(client *ldapclient.ADClient, previous, current []ldapclient.TrustedDomainInfo) {
	if client == nil || d.cfg.IsolatedKerberos {
		return
	}

	known := make(map[string]struct{}, len(previous))
	for _, td := range previous {
		key := normalizeDomainKey(td.DNSDomain)
		if key == "" {
			continue
		}
		known[key] = struct{}{}
	}

	for _, td := range current {
		domain := normalizeDomainKey(td.DNSDomain)
		if domain == "" {
			continue
		}
		if _, existed := known[domain]; existed {
			continue
		}
		if _, alreadyStarted := d.trustedWarmups.LoadOrStore(domain, struct{}{}); alreadyStarted {
			continue
		}
		logging.Infof("[DOMAIN] New trusted domain discovered: %s (starting warmup)", domain)
		go client.WarmupTrustedDomain(domain)
	}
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

	entries := make([]ldapclient.TrustedDomainInfo, 0, 8)
	entries = append(entries, ldapclient.TrustedDomainInfo{
		Domain:    "BUILTIN",
		DNSDomain: "",
		SID:       "S-1-5-32",
		TrustType: "Local",
		Inbound:   false,
		Outbound:  false,
		Forest:    false,
		Online:    true,
	})

	if hostname, err := os.Hostname(); err == nil && hostname != "" {
		if idx := strings.Index(hostname, "."); idx != -1 {
			hostname = hostname[:idx]
		}
		hostname = strings.ToUpper(hostname)

		machineSID := strings.TrimSpace(localSIDOverride)
		if machineSID == "" {
			if sid, err := getLocalMachineSID(); err == nil {
				machineSID = sid
			} else if sid, err := d.GetComputerSID(hostname); err == nil {
				machineSID = sid
			}
		}

		entries = append(entries, ldapclient.TrustedDomainInfo{
			Domain:    hostname,
			DNSDomain: "",
			SID:       machineSID,
			TrustType: "Local",
			Inbound:   false,
			Outbound:  false,
			Forest:    true,
			Online:    true,
		})
	}

	entries = append(entries, ldapclient.TrustedDomainInfo{
		Domain:    netbiosName,
		DNSDomain: d.dnsDomain,
		SID:       domainSID,
		TrustType: "Workstation",
		Inbound:   true,
		Outbound:  false,
		Forest:    false,
		Online:    true,
	})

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

func getLocalMachineSID() (string, error) {
	output, err := exec.Command("net", "getlocalsid").Output()
	if err != nil {
		return "", fmt.Errorf("run net getlocalsid: %w", err)
	}
	for _, field := range strings.Fields(string(output)) {
		if strings.HasPrefix(field, "S-1-5-") {
			return strings.TrimSpace(field), nil
		}
	}
	return "", fmt.Errorf("local SID not found in net getlocalsid output")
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

func normalizeDomainKey(domain string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
}

func isDomainOnline(dnsDomain string) bool {
	if dnsDomain == "" {
		return true
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	service := "_ldap._tcp.dc._msdcs." + dnsDomain
	resolver := &net.Resolver{}
	_, addrs, err := resolver.LookupSRV(ctx, "", "", service)
	return err == nil && len(addrs) > 0
}
