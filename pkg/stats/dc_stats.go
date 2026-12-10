package stats

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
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
	Latency [6]uint64
}

type dcRating struct {
	TCPAvgMS        float64
	KRBAvgMS        float64
	LDAPAvgMS       float64
	TCPFailureEMA   float64
	GeneralErrorEMA float64
	Samples         uint64
	UpdatedAt       time.Time
}

type dcObservations struct {
	mu      sync.Mutex
	totals  map[dcOpKey]dcOpAggregate
	last    map[dcOpKey]dcOpAggregate
	ratings map[string]dcRating
}

const (
	// MaxObservedDCs bounds retained controllers; a new controller displaces the least recently observed one.
	MaxObservedDCs       = 64
	dcRatingLatencyAlpha = 0.35
	dcRatingPenaltyAlpha = 0.45
	tcpWeight            = 0.55
	krbWeight            = 0.25
	ldapWeight           = 0.20
	unknownLatencyMS     = 2500.0
	tcpFailurePenaltyMS  = 12000.0
	errorPenaltyMS       = 2500.0
	maxDCHostnameLen     = 253

	dcCatTCP      = "tcp"
	dcCatKRB      = "krb"
	dcCatDNS      = "dns"
	dcCatLDAP     = "ldap"
	dcCatOther    = "other"
	dcMethodKRB   = "kerberos"
	latencyOverfl = 5
)

func normalizeDC(dc string) string {
	dc = strings.TrimSpace(dc)
	if len(dc) > maxDCHostnameLen {
		return dcCatOther
	}
	dc = strings.ToLower(dc)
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

func (c *Collector) recordDCOperation(dc, category, op, _ string, dur time.Duration, err error) {
	if c == nil {
		return
	}
	var method string
	normalizedDC := normalizeDC(dc)
	switch category {
	case dcCatTCP:
		op, method = "connect", "network"
	case dcCatKRB:
		if op != "as" && op != "tgs" {
			op = dcCatOther
		}
		method = dcMethodKRB
	case dcCatDNS:
		op, method = "discovery", dcCatDNS
	case dcCatLDAP:
		op, method = "search", dcCatLDAP
	default:
		category, op, method = dcCatOther, dcCatOther, dcCatOther
	}
	key := dcOpKey{
		DC:       normalizedDC,
		Category: normalizeLabel(category, dcCatOther),
		Op:       normalizeLabel(op, "unspecified"),
		Method:   normalizeLabel(method, "n/a"),
	}

	observedDCs := &c.dcs
	observedDCs.mu.Lock()
	if observedDCs.totals == nil {
		observedDCs.totals = make(map[dcOpKey]dcOpAggregate)
		observedDCs.last = make(map[dcOpKey]dcOpAggregate)
		observedDCs.ratings = make(map[string]dcRating)
	}
	observedDCs.evictOldestLocked(normalizedDC)
	agg := observedDCs.totals[key]
	agg.Count++
	if err != nil {
		agg.Errors++
	}
	if dur > 0 {
		agg.TotalNS += uint64(dur)
	}
	bucket := latencyOverfl
	for index, limit := range []time.Duration{time.Millisecond, 10 * time.Millisecond, 100 * time.Millisecond, time.Second, 5 * time.Second} {
		if dur <= limit {
			bucket = index
			break
		}
	}
	agg.Latency[bucket]++
	observedDCs.totals[key] = agg
	observedDCs.updateRatingLocked(normalizedDC, key.Category, dur, err)
	observedDCs.mu.Unlock()
}

func (observations *dcObservations) evictOldestLocked(dc string) {
	if _, exists := observations.ratings[dc]; exists || len(observations.ratings) < MaxObservedDCs {
		return
	}
	oldest := ""
	var updated time.Time
	for name, rating := range observations.ratings {
		if oldest == "" || rating.UpdatedAt.Before(updated) {
			oldest, updated = name, rating.UpdatedAt
		}
	}
	delete(observations.ratings, oldest)
	for key := range observations.totals {
		if key.DC == oldest {
			delete(observations.totals, key)
			delete(observations.last, key)
		}
	}
}

func updateEMA(current *float64, sample, alpha float64) {
	if *current == 0 {
		*current = sample
		return
	}
	*current = alpha*sample + (1-alpha)*(*current)
}

func (observations *dcObservations) updateRatingLocked(dc, category string, dur time.Duration, err error) {
	rating := observations.ratings[dc]
	if dur > 0 {
		latencyMS := float64(dur) / float64(time.Millisecond)
		switch category {
		case dcCatTCP:
			updateEMA(&rating.TCPAvgMS, latencyMS, dcRatingLatencyAlpha)
		case dcCatKRB:
			updateEMA(&rating.KRBAvgMS, latencyMS, dcRatingLatencyAlpha)
		case dcCatLDAP:
			updateEMA(&rating.LDAPAvgMS, latencyMS, dcRatingLatencyAlpha)
		}
	}

	tcpFailureSample := 0.0
	generalErrorSample := 0.0
	if err != nil {
		if category == dcCatTCP {
			tcpFailureSample = 1.0
		} else {
			generalErrorSample = 1.0
		}
	}
	updateEMA(&rating.TCPFailureEMA, tcpFailureSample, dcRatingPenaltyAlpha)
	updateEMA(&rating.GeneralErrorEMA, generalErrorSample, dcRatingPenaltyAlpha)
	rating.Samples++
	rating.UpdatedAt = time.Now().UTC()
	observations.ratings[dc] = rating
}

func ratedLatency(avg float64) float64 {
	if avg <= 0 || math.IsNaN(avg) || math.IsInf(avg, 0) {
		return unknownLatencyMS
	}
	return avg
}

func scoreDCRating(rating dcRating) float64 {
	base := tcpWeight*ratedLatency(rating.TCPAvgMS) + krbWeight*ratedLatency(rating.KRBAvgMS) + ldapWeight*ratedLatency(rating.LDAPAvgMS)
	penalty := rating.TCPFailureEMA*tcpFailurePenaltyMS + rating.GeneralErrorEMA*errorPenaltyMS
	return base + penalty
}

// DCRatingScore returns a latency-based score with failure penalties; lower
// scores are better. The boolean is false if no observations are retained for dc.
func (c *Collector) DCRatingScore(dc string) (float64, bool) {
	if c == nil {
		return 0, false
	}
	observedDCs := &c.dcs
	observedDCs.mu.Lock()
	defer observedDCs.mu.Unlock()
	rating, ok := observedDCs.ratings[normalizeDC(dc)]
	if !ok || rating.Samples == 0 {
		return 0, false
	}
	return scoreDCRating(rating), true
}

// ObserveDCTCPHandshake records a connection attempt and updates the
// controller's rating. All attempts share the same connect bucket regardless of op.
func (c *Collector) ObserveDCTCPHandshake(dc, op string, dur time.Duration, err error) {
	c.recordDCOperation(dc, dcCatTCP, op, "network", dur, err)
}

// ObserveDCKRBAS records an authentication-service exchange under dc;
// kdcAddr is not retained or used as a metric label.
func (c *Collector) ObserveDCKRBAS(dc, _ string, dur time.Duration, err error) {
	c.recordDCOperation(dc, dcCatKRB, "as", dcMethodKRB, dur, err)
}

// ObserveDCKRBTGS records a ticket-granting exchange under dc without labeling
// the observation by service principal.
func (c *Collector) ObserveDCKRBTGS(dc, _ string, dur time.Duration, err error) {
	c.recordDCOperation(dc, dcCatKRB, "tgs", dcMethodKRB, dur, err)
}

// DCOperationSnapshot holds cumulative counts and timings for one controller,
// service, and operation. Latency buckets have upper bounds of 1 ms, 10 ms,
// 100 ms, 1 s, and 5 s, followed by an overflow bucket.
type DCOperationSnapshot struct {
	DC        string    `json:"dc"`
	Service   string    `json:"service"`
	Operation string    `json:"operation"`
	Count     uint64    `json:"count"`
	Errors    uint64    `json:"errors"`
	TotalNS   uint64    `json:"total_ns"`
	Latency   [6]uint64 `json:"latency_buckets"`
}

// DCOperations copies the retained operation totals, sorted by controller,
// service, then operation.
func (c *Collector) DCOperations() []DCOperationSnapshot {
	if c == nil {
		return []DCOperationSnapshot{}
	}
	observedDCs := &c.dcs
	observedDCs.mu.Lock()
	defer observedDCs.mu.Unlock()
	result := make([]DCOperationSnapshot, 0, len(observedDCs.totals))
	for key, value := range observedDCs.totals {
		result = append(result, DCOperationSnapshot{DC: key.DC, Service: key.Category, Operation: key.Op, Count: value.Count, Errors: value.Errors, TotalNS: value.TotalNS, Latency: value.Latency})
	}
	sort.Slice(result, func(left, right int) bool {
		if result[left].DC != result[right].DC {
			return result[left].DC < result[right].DC
		}
		if result[left].Service != result[right].Service {
			return result[left].Service < result[right].Service
		}
		return result[left].Operation < result[right].Operation
	})
	return result
}

// ObserveDCDNSQuery records discovery timing and failures under dc without
// retaining the query or method as a metric label.
func (c *Collector) ObserveDCDNSQuery(dc, query, method string, dur time.Duration, err error) {
	c.recordDCOperation(dc, "dns", query, method, dur, err)
}

// ObserveDCLDAPQuery records an LDAP search under dc, grouping all query types
// and methods into one search bucket.
func (c *Collector) ObserveDCLDAPQuery(dc, queryType, method string, dur time.Duration, err error) {
	c.recordDCOperation(dc, "ldap", queryType, method, dur, err)
}

// StartPeriodicDCStatsLoggerWithInterval logs cumulative and interval
// controller statistics until stop signals. A nonpositive interval uses one minute.
func (c *Collector) StartPeriodicDCStatsLoggerWithInterval(interval time.Duration, stop <-chan struct{}) {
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
			c.logDCStatsSnapshot()
		}
	}
}

func (c *Collector) logDCStatsSnapshot() {
	observedDCs := &c.dcs
	observedDCs.mu.Lock()
	defer observedDCs.mu.Unlock()
	if len(observedDCs.totals) == 0 {
		return
	}

	keys := sortedDCStatsKeys(observedDCs.totals)
	logger := c.logger
	logger.Infof("[DC-STATS] cumulative averages")
	logger.Infof("%s", dcStatsHeaderLine("all"))
	for _, key := range keys {
		agg := observedDCs.totals[key]
		logger.Infof("%s", dcStatsDataLine(
			"all", key.DC, key.Category, key.Method, key.Op,
			agg.Count, agg.Errors, formatDCAvgDurationMs(agg.TotalNS, agg.Count),
		))
	}
	c.logDCStatsDeltaLocked(keys, observedDCs)
}

func sortedDCStatsKeys(totals map[dcOpKey]dcOpAggregate) []dcOpKey {
	keys := make([]dcOpKey, 0, len(totals))
	for k := range totals {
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
	return keys
}

func (c *Collector) logDCStatsDeltaLocked(keys []dcOpKey, observedDCs *dcObservations) {
	logger := c.logger
	logger.Infof("[DC-STATS] interval averages (since last print)")
	logger.Infof("%s", dcStatsHeaderLine("delta"))
	for _, key := range keys {
		cur := observedDCs.totals[key]
		prev := observedDCs.last[key]
		deltaCount := cur.Count - prev.Count
		if deltaCount == 0 {
			continue
		}
		logger.Infof("%s", dcStatsDataLine(
			"delta", key.DC, key.Category, key.Method, key.Op,
			deltaCount, cur.Errors-prev.Errors, formatDCAvgDurationMs(cur.TotalNS-prev.TotalNS, deltaCount),
		))
		observedDCs.last[key] = cur
	}
	for key, cur := range observedDCs.totals {
		if _, ok := observedDCs.last[key]; !ok {
			observedDCs.last[key] = cur
		}
	}
}

func dcStatsHeaderLine(kind string) string {
	return fmt.Sprintf("[DC-STATS][%s] %-24s %-8s %-22s %-26s %8s %8s %10s",
		kind,
		"dc",
		"cat",
		"method",
		"op",
		"count",
		"errors",
		"avg",
	)
}

func dcStatsDataLine(kind, dc, category, method, op string, count, errors uint64, avg string) string {
	return fmt.Sprintf("[DC-STATS][%s] %-24.24s %-8.8s %-22.22s %-26.26s %8d %8d %10s",
		kind,
		dc,
		category,
		method,
		op,
		count,
		errors,
		avg,
	)
}

func formatDCAvgDurationMs(totalNs uint64, count uint64) string {
	if count == 0 {
		return ""
	}
	avg := totalNs / count
	if avg == 0 {
		return ""
	}
	if avg < uint64(50*time.Microsecond) {
		return "  <   "
	}
	milliseconds := float64(avg) / float64(time.Millisecond)
	if avg <= math.MaxInt64 {
		milliseconds = time.Duration(avg).Seconds() * 1000
	}
	formatted := fmt.Sprintf("%.1f ms", milliseconds)
	if strings.HasPrefix(formatted, "0.") {
		formatted = " " + formatted[1:]
	}
	return formatted
}
