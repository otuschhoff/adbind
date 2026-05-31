package stats

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

type dcOpKey struct {
	DC       string
	Category string
	Op       string
	Method   string
}

type dcOpAggregate struct {
	Count   uint64
	Errors  uint64
	TotalNS uint64
}

var (
	dcStatsMu   sync.Mutex
	dcStats     = make(map[dcOpKey]dcOpAggregate)
	dcStatsLast = make(map[dcOpKey]dcOpAggregate)
)

func normalizeDC(dc string) string {
	dc = strings.ToLower(strings.TrimSpace(dc))
	if dc == "" {
		return "unknown"
	}
	return dc
}

func normalizeLabel(v, fallback string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return fallback
	}
	return v
}

func recordDCOperation(dc, category, op, method string, dur time.Duration, err error) {
	key := dcOpKey{
		DC:       normalizeDC(dc),
		Category: normalizeLabel(category, "other"),
		Op:       normalizeLabel(op, "unspecified"),
		Method:   normalizeLabel(method, "n/a"),
	}

	dcStatsMu.Lock()
	agg := dcStats[key]
	agg.Count++
	if err != nil {
		agg.Errors++
	}
	if dur > 0 {
		agg.TotalNS += uint64(dur.Nanoseconds())
	}
	dcStats[key] = agg
	dcStatsMu.Unlock()
}

func ObserveDCTCPHandshake(dc, op string, dur time.Duration, err error) {
	recordDCOperation(dc, "tcp", op, "network", dur, err)
}

func ObserveDCKRBAS(dc, kdcAddr string, dur time.Duration, err error) {
	recordDCOperation(dc, "krb", normalizeLabel(kdcAddr, "as"), "AuthenticateToServer/AS", dur, err)
}

func ObserveDCKRBTGS(dc, spn string, dur time.Duration, err error) {
	recordDCOperation(dc, "krb", normalizeLabel(spn, "tgs"), "AuthenticateToServer/TGS", dur, err)
}

func ObserveDCDNSQuery(dc, query, method string, dur time.Duration, err error) {
	recordDCOperation(dc, "dns", query, method, dur, err)
}

func ObserveDCLDAPQuery(dc, queryType, method string, dur time.Duration, err error) {
	recordDCOperation(dc, "ldap", queryType, method, dur, err)
}

func StartPeriodicDCStatsLoggerWithInterval(interval time.Duration, stop <-chan struct{}) {
	if interval <= 0 {
		interval = time.Minute
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			logDCStatsSnapshot()
		}
	}
}

func logDCStatsSnapshot() {
	dcStatsMu.Lock()
	if len(dcStats) == 0 {
		dcStatsMu.Unlock()
		return
	}

	keys := make([]dcOpKey, 0, len(dcStats))
	for k := range dcStats {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].DC != keys[j].DC {
			return keys[i].DC < keys[j].DC
		}
		if keys[i].Category != keys[j].Category {
			return keys[i].Category < keys[j].Category
		}
		if keys[i].Method != keys[j].Method {
			return keys[i].Method < keys[j].Method
		}
		return keys[i].Op < keys[j].Op
	})

	logger := logging.Default()
	logger.Infof("[DC-STATS] cumulative averages")
	for _, key := range keys {
		agg := dcStats[key]
		avgMS := 0.0
		if agg.Count > 0 {
			avgMS = float64(agg.TotalNS) / float64(agg.Count) / float64(time.Millisecond)
		}
		logger.Infof("[DC-STATS][all] dc=%s cat=%s method=%s op=%s count=%d errors=%d avg=%.1f ms", key.DC, key.Category, key.Method, key.Op, agg.Count, agg.Errors, avgMS)
	}

	logger.Infof("[DC-STATS] interval averages (since last print)")
	for _, key := range keys {
		cur := dcStats[key]
		prev := dcStatsLast[key]
		deltaCount := cur.Count - prev.Count
		if deltaCount == 0 {
			continue
		}
		deltaErrors := cur.Errors - prev.Errors
		deltaNS := cur.TotalNS - prev.TotalNS
		avgMS := float64(deltaNS) / float64(deltaCount) / float64(time.Millisecond)
		logger.Infof("[DC-STATS][delta] dc=%s cat=%s method=%s op=%s count=%d errors=%d avg=%.1f ms", key.DC, key.Category, key.Method, key.Op, deltaCount, deltaErrors, avgMS)
		dcStatsLast[key] = cur
	}

	for key, cur := range dcStats {
		if _, ok := dcStatsLast[key]; !ok {
			dcStatsLast[key] = cur
		}
	}
	dcStatsMu.Unlock()
}

func formatDCStatError(dc, op string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("dc=%s op=%s: %w", dc, op, err)
}
