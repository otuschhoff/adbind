package stats

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

// RequestSnapshot holds cumulative outcomes and timings for one service.
// Latency buckets have upper bounds of 1 ms, 10 ms, 100 ms, 1 s, and 5 s,
// followed by an overflow bucket.
type RequestSnapshot struct {
	Service  string    `json:"service"`
	Count    uint64    `json:"count"`
	Errors   uint64    `json:"errors"`
	Timeouts uint64    `json:"timeouts"`
	Canceled uint64    `json:"canceled"`
	TotalNS  uint64    `json:"total_ns"`
	Latency  [6]uint64 `json:"latency_buckets"`
}

type atomicServiceCounters struct {
	count    atomic.Uint64
	errors   atomic.Uint64
	timeouts atomic.Uint64
	canceled atomic.Uint64
	totalNS  atomic.Uint64
	latency  [6]atomic.Uint64
}

// RequestCounters accumulates request measurements for one runtime. Its zero
// value is ready to use; a nil receiver disables recording.
type RequestCounters struct {
	services [requestServiceCount]atomicServiceCounters
}

const (
	requestNSS = iota
	requestDNS
	requestKerberos
	requestAutofs
	requestSSH
	requestSudo
	requestInfoPipe
	requestServiceCount
)

//nolint:gochecknoglobals // Immutable latency bucket upper bounds shared across stats recorders.
var latencyBucketBounds = [latencyOverfl]time.Duration{
	time.Millisecond,
	10 * time.Millisecond,
	100 * time.Millisecond,
	time.Second,
	5 * time.Second,
}

func latencyBucket(d time.Duration) int {
	for index, limit := range latencyBucketBounds {
		if d <= limit {
			return index
		}
	}
	return latencyOverfl
}

// ObserveRequest adds one observation for a recognized service. Either a
// non-nil err or failed counts as an error; context cancellation and deadline
// errors also increment their own counters. Unrecognized services are ignored.
func (c *RequestCounters) ObserveRequest(service string, duration time.Duration, err error, failed bool) {
	if c == nil {
		return
	}
	var index int
	switch service {
	case "nss":
		index = requestNSS
	case "dns":
		index = requestDNS
	case "kerberos":
		index = requestKerberos
	case "autofs":
		index = requestAutofs
	case "ssh":
		index = requestSSH
	case "sudo":
		index = requestSudo
	case "infopipe":
		index = requestInfoPipe
	default:
		return
	}
	stats := &c.services[index]
	stats.count.Add(1)
	if err != nil || failed {
		stats.errors.Add(1)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		stats.timeouts.Add(1)
	}
	if errors.Is(err, context.Canceled) {
		stats.canceled.Add(1)
	}
	if duration > 0 {
		stats.totalNS.Add(uint64(duration))
	}
	stats.latency[latencyBucket(duration)].Add(1)
}

// Snapshot copies the cumulative counters for each supported service,
// including services that have not recorded any requests.
func (c *RequestCounters) Snapshot() []RequestSnapshot {
	names := [requestServiceCount]string{
		requestNSS:      "nss",
		requestDNS:      "dns",
		requestKerberos: "kerberos",
		requestAutofs:   "autofs",
		requestSSH:      "ssh",
		requestSudo:     "sudo",
		requestInfoPipe: "infopipe",
	}
	snapshot := make([]RequestSnapshot, requestServiceCount)
	for i, name := range names {
		snapshot[i].Service = name
		if c == nil {
			continue
		}
		src := &c.services[i]
		snapshot[i].Count = src.count.Load()
		snapshot[i].Errors = src.errors.Load()
		snapshot[i].Timeouts = src.timeouts.Load()
		snapshot[i].Canceled = src.canceled.Load()
		snapshot[i].TotalNS = src.totalNS.Load()
		for b := range snapshot[i].Latency {
			snapshot[i].Latency[b] = src.latency[b].Load()
		}
	}
	return snapshot
}
