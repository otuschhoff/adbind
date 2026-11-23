// Package stats collects request, cache, and domain-controller metrics and
// exposes service diagnostics through periodic logs and a loopback HTTP observer.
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

// These counters accumulate for the lifetime of the process, independent of
// the lifetime of any individual periodic logger.
var totals struct {
	dns, kerberos, ldap protocolTotals
}

// IncDNS counts one DNS request for periodic rate reporting.
func IncDNS() { totals.dns.requests.Add(1) }

// IncKRB counts one Kerberos request for periodic rate reporting.
func IncKRB() { totals.kerberos.requests.Add(1) }

// IncLDAP counts one LDAP request for periodic rate reporting.
func IncLDAP() { totals.ldap.requests.Add(1) }

// IncDNSCacheHit records one DNS hit without changing the request total.
func IncDNSCacheHit() { totals.dns.hits.Add(1) }

// IncDNSCacheMiss records one DNS miss without changing the request total.
func IncDNSCacheMiss() { totals.dns.misses.Add(1) }

// IncKRBCacheHit records one Kerberos hit without changing the request total.
func IncKRBCacheHit() { totals.kerberos.hits.Add(1) }

// IncKRBCacheMiss records one Kerberos miss without changing the request total.
func IncKRBCacheMiss() { totals.kerberos.misses.Add(1) }

// IncLDAPCacheHit records one LDAP hit without changing the request total.
func IncLDAPCacheHit() { totals.ldap.hits.Add(1) }

// IncLDAPCacheMiss records one LDAP miss without changing the request total.
func IncLDAPCacheMiss() { totals.ldap.misses.Add(1) }

// StartPeriodicStatsLogger logs request rates and cache statistics once a
// minute, blocking until stop signals.
func StartPeriodicStatsLogger(stop <-chan struct{}) {
	StartPeriodicStatsLoggerWithInterval(time.Minute, stop)
}

// StartPeriodicStatsLoggerWithInterval logs request rates, cache hits and misses,
// and persisted entry counts until stop signals. A nonpositive interval uses one minute.
func StartPeriodicStatsLoggerWithInterval(interval time.Duration, stop <-chan struct{}) {
	if interval <= 0 {
		interval = time.Minute
	}
	logger := logging.Default()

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
			store := persist.Global()

			dnsTotal := totals.dns.requests.Load()
			krbTotal := totals.kerberos.requests.Load()
			ldapTotal := totals.ldap.requests.Load()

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
			dnsHits := totals.dns.hits.Load()
			dnsMisses := totals.dns.misses.Load()
			krbHits := totals.kerberos.hits.Load()
			krbMisses := totals.kerberos.misses.Load()
			ldapHits := totals.ldap.hits.Load()
			ldapMisses := totals.ldap.misses.Load()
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
			persist.ReportFailure(persist.StoreMaintenance, persist.Count, err)
			return "unknown"
		}
		total += count
	}
	return strconv.Itoa(total)
}
