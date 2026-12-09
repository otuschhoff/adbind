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

type periodicStatsCursor struct {
	start    time.Time
	lastAt   time.Time
	lastDNS  uint64
	lastKRB  uint64
	lastLDAP uint64
}

// StartPeriodicStatsLoggerWithInterval logs request rates, cache hits and misses,
// and persisted entry counts until stop signals. A nonpositive interval uses one minute.
func (c *Collector) StartPeriodicStatsLoggerWithInterval(interval time.Duration, stop <-chan struct{}) {
	if interval <= 0 {
		interval = time.Minute
	}
	now := time.Now()
	cursor := periodicStatsCursor{start: now, lastAt: now}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case tick := <-ticker.C:
			c.logPeriodicStatsTick(tick, interval, &cursor)
		}
	}
}

func (c *Collector) logPeriodicStatsTick(now time.Time, interval time.Duration, cursor *periodicStatsCursor) {
	store := c.store()
	dnsTotal := c.dns.requests.Load()
	krbTotal := c.kerberos.requests.Load()
	ldapTotal := c.ldap.requests.Load()

	intervalSec := now.Sub(cursor.lastAt).Seconds()
	if intervalSec <= 0 {
		intervalSec = interval.Seconds()
		if intervalSec <= 0 {
			intervalSec = 60
		}
	}
	uptimeSec := now.Sub(cursor.start).Seconds()
	if uptimeSec <= 0 {
		uptimeSec = 1
	}

	c.logger.Infof("[STATS] cache_entries dns=%s krb=%s ldap=%s | cache_hm dns=%d/%d krb=%d/%d ldap=%d/%d | rps_60s dns=%.2f krb=%.2f ldap=%.2f | rps_avg dns=%.2f krb=%.2f ldap=%.2f",
		persistedEntryCount(store, dnsSRVPrefix, dnsHostPrefix, dnsWirePrefix),
		persistedEntryCount(store, krbTicketPref, krbTGTPref),
		persistedEntryCount(store, ldapObjPrefix),
		c.dns.hits.Load(), c.dns.misses.Load(),
		c.kerberos.hits.Load(), c.kerberos.misses.Load(),
		c.ldap.hits.Load(), c.ldap.misses.Load(),
		float64(dnsTotal-cursor.lastDNS)/intervalSec,
		float64(krbTotal-cursor.lastKRB)/intervalSec,
		float64(ldapTotal-cursor.lastLDAP)/intervalSec,
		float64(dnsTotal)/uptimeSec,
		float64(krbTotal)/uptimeSec,
		float64(ldapTotal)/uptimeSec,
	)

	cursor.lastAt = now
	cursor.lastDNS = dnsTotal
	cursor.lastKRB = krbTotal
	cursor.lastLDAP = ldapTotal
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
