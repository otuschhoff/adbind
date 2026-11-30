// Package stats collects request, cache, and domain-controller metrics and
// exposes service diagnostics through periodic logs and a loopback HTTP observer.
// The daemon keeps a Collector for its lifetime so reloads do not reset
// cumulative counts or controller ratings.
package stats

import (
	"strconv"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
)

const (
	dnsSRVPrefix  = "dns:srv:"
	dnsHostPrefix = "dns:host:"
	dnsWirePrefix = "dns:wire:v1:"
	krbTicketPref = "krb5:ticket:v1:"
	krbTGTPref    = "krb5:tgt:v1:"
	ldapObjPrefix = "ldap:obj:v2:"
)

type protocolTotals struct {
	requests atomic.Uint64
	hits     atomic.Uint64
	misses   atomic.Uint64
}

// Collector owns protocol counters and controller observations for one runtime.
// Share it across generations to retain metrics and controller ratings on reload.
// Its zero value is ready to use; a nil collector disables recording.
type Collector struct {
	logger *logging.Logger

	dns, kerberos, ldap protocolTotals
	dcs                 dcObservations
	health              *persist.HealthTracker
	activeStore         func() *persist.Store
}

// NewCollector binds persistence diagnostics to this runtime.
func NewCollector(appLogger *logging.Logger, health *persist.HealthTracker, activeStore func() *persist.Store) *Collector {
	return &Collector{logger: appLogger, health: health, activeStore: activeStore}
}

func (c *Collector) store() *persist.Store {
	if c == nil || c.activeStore == nil {
		return nil
	}
	return c.activeStore()
}

// IncDNS counts one DNS request for periodic rate reporting.
func (c *Collector) IncDNS() {
	if c != nil {
		c.dns.requests.Add(1)
	}
}

// IncKRB counts one Kerberos request for periodic rate reporting.
func (c *Collector) IncKRB() {
	if c != nil {
		c.kerberos.requests.Add(1)
	}
}

// IncLDAP counts one LDAP request for periodic rate reporting.
func (c *Collector) IncLDAP() {
	if c != nil {
		c.ldap.requests.Add(1)
	}
}

// IncDNSCacheHit records one DNS hit without changing the request total.
func (c *Collector) IncDNSCacheHit() {
	if c != nil {
		c.dns.hits.Add(1)
	}
}

// IncDNSCacheMiss records one DNS miss without changing the request total.
func (c *Collector) IncDNSCacheMiss() {
	if c != nil {
		c.dns.misses.Add(1)
	}
}

// IncKRBCacheHit records one Kerberos hit without changing the request total.
func (c *Collector) IncKRBCacheHit() {
	if c != nil {
		c.kerberos.hits.Add(1)
	}
}

// IncKRBCacheMiss records one Kerberos miss without changing the request total.
func (c *Collector) IncKRBCacheMiss() {
	if c != nil {
		c.kerberos.misses.Add(1)
	}
}

// IncLDAPCacheHit records one LDAP hit without changing the request total.
func (c *Collector) IncLDAPCacheHit() {
	if c != nil {
		c.ldap.hits.Add(1)
	}
}

// IncLDAPCacheMiss records one LDAP miss without changing the request total.
func (c *Collector) IncLDAPCacheMiss() {
	if c != nil {
		c.ldap.misses.Add(1)
	}
}

// StartPeriodicStatsLogger logs request rates and cache statistics once a
// minute, blocking until stop signals.
func (c *Collector) StartPeriodicStatsLogger(stop <-chan struct{}) {
	c.StartPeriodicStatsLoggerWithInterval(time.Minute, stop)
}

// StartPeriodicStatsLoggerWithInterval logs request rates, cache hits and misses,
// and persisted entry counts until stop signals. A nonpositive interval uses one minute.
func (c *Collector) StartPeriodicStatsLoggerWithInterval(interval time.Duration, stop <-chan struct{}) {
	if interval <= 0 {
		interval = time.Minute
	}
	logger := c.logger

	start := time.Now()
	lastAt := start
	lastDNS := uint64(0)
	lastKRB := uint64(0)
	lastLDAP := uint64(0)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			store := c.store()

			dnsTotal := c.dns.requests.Load()
			krbTotal := c.kerberos.requests.Load()
			ldapTotal := c.ldap.requests.Load()

			intervalSec := now.Sub(lastAt).Seconds()
			if intervalSec <= 0 {
				intervalSec = interval.Seconds()
				if intervalSec <= 0 {
					intervalSec = 60
				}
			}

			dnsDelta := dnsTotal - lastDNS
			krbDelta := krbTotal - lastKRB
			ldapDelta := ldapTotal - lastLDAP

			dnsRPS := float64(dnsDelta) / intervalSec
			krbRPS := float64(krbDelta) / intervalSec
			ldapRPS := float64(ldapDelta) / intervalSec

			uptimeSec := now.Sub(start).Seconds()
			if uptimeSec <= 0 {
				uptimeSec = 1
			}
			dnsAvg := float64(dnsTotal) / uptimeSec
			krbAvg := float64(krbTotal) / uptimeSec
			ldapAvg := float64(ldapTotal) / uptimeSec

			dnsEntries := persistedEntryCount(store, dnsSRVPrefix, dnsHostPrefix, dnsWirePrefix)
			krbEntries := persistedEntryCount(store, krbTicketPref, krbTGTPref)
			ldapEntries := persistedEntryCount(store, ldapObjPrefix)
			dnsHits := c.dns.hits.Load()
			dnsMisses := c.dns.misses.Load()
			krbHits := c.kerberos.hits.Load()
			krbMisses := c.kerberos.misses.Load()
			ldapHits := c.ldap.hits.Load()
			ldapMisses := c.ldap.misses.Load()
			logger.Infof("[STATS] cache_entries dns=%s krb=%s ldap=%s | cache_hm dns=%d/%d krb=%d/%d ldap=%d/%d | rps_60s dns=%.2f krb=%.2f ldap=%.2f | rps_avg dns=%.2f krb=%.2f ldap=%.2f",
				dnsEntries, krbEntries, ldapEntries,
				dnsHits, dnsMisses, krbHits, krbMisses, ldapHits, ldapMisses,
				dnsRPS, krbRPS, ldapRPS,
				dnsAvg, krbAvg, ldapAvg,
			)

			lastAt = now
			lastDNS = dnsTotal
			lastKRB = krbTotal
			lastLDAP = ldapTotal
		}
	}
}

func persistedEntryCount(store *persist.Store, prefixes ...string) string {
	if store == nil {
		return "disabled"
	}
	total := 0
	for _, prefix := range prefixes {
		count, err := store.CountPrefix(prefix)
		if err != nil {
			store.ReportFailure(persist.StoreMaintenance, persist.Count, err)
			return "unknown"
		}
		total += count
	}
	return strconv.Itoa(total)
}
