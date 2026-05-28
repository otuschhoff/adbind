package stats

import (
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
)

const (
	dnsSRVPrefix  = "dns:srv:"
	dnsHostPrefix = "dns:host:"
	krbTicketPref = "krb5:ticket:v1:"
	krbTGTPref    = "krb5:tgt:v1:"
	ldapObjPrefix = "ldap:obj:v1:"
)

var (
	dnsRequests  atomic.Uint64
	krbRequests  atomic.Uint64
	ldapRequests atomic.Uint64

	dnsCacheHits    atomic.Uint64
	dnsCacheMisses  atomic.Uint64
	krbCacheHits    atomic.Uint64
	krbCacheMisses  atomic.Uint64
	ldapCacheHits   atomic.Uint64
	ldapCacheMisses atomic.Uint64
)

func IncDNS()  { dnsRequests.Add(1) }
func IncKRB()  { krbRequests.Add(1) }
func IncLDAP() { ldapRequests.Add(1) }

func IncDNSCacheHit()   { dnsCacheHits.Add(1) }
func IncDNSCacheMiss()  { dnsCacheMisses.Add(1) }
func IncKRBCacheHit()   { krbCacheHits.Add(1) }
func IncKRBCacheMiss()  { krbCacheMisses.Add(1) }
func IncLDAPCacheHit()  { ldapCacheHits.Add(1) }
func IncLDAPCacheMiss() { ldapCacheMisses.Add(1) }

func StartPeriodicStatsLogger(stop <-chan struct{}) {
	StartPeriodicStatsLoggerWithInterval(time.Minute, stop)
}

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

			dnsTotal := dnsRequests.Load()
			krbTotal := krbRequests.Load()
			ldapTotal := ldapRequests.Load()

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

			dnsEntries := 0
			krbEntries := 0
			ldapEntries := 0
			dnsHits := dnsCacheHits.Load()
			dnsMisses := dnsCacheMisses.Load()
			krbHits := krbCacheHits.Load()
			krbMisses := krbCacheMisses.Load()
			ldapHits := ldapCacheHits.Load()
			ldapMisses := ldapCacheMisses.Load()
			if store != nil {
				if c, err := store.CountPrefix(dnsSRVPrefix); err == nil {
					dnsEntries += c
				}
				if c, err := store.CountPrefix(dnsHostPrefix); err == nil {
					dnsEntries += c
				}
				if c, err := store.CountPrefix(krbTicketPref); err == nil {
					krbEntries += c
				}
				if c, err := store.CountPrefix(krbTGTPref); err == nil {
					krbEntries += c
				}
				if c, err := store.CountPrefix(ldapObjPrefix); err == nil {
					ldapEntries = c
				}
			}

			logger.Infof("[STATS] cache_entries dns=%d krb=%d ldap=%d | cache_hm dns=%d/%d krb=%d/%d ldap=%d/%d | rps_60s dns=%.2f krb=%.2f ldap=%.2f | rps_avg dns=%.2f krb=%.2f ldap=%.2f",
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
