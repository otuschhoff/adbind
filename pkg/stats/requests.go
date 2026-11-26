package stats

import (
	"context"
	"errors"
	"sync"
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

var requestCounters = struct {
	mu       sync.Mutex
	services [7]RequestSnapshot
}{
	services: [...]RequestSnapshot{
		{Service: "nss"},
		{Service: "dns"},
		{Service: "kerberos"},
		{Service: "autofs"},
		{Service: "ssh"},
		{Service: "sudo"},
		{Service: "infopipe"},
	},
}

// ObserveRequest adds one observation for a recognized service. Either a
// non-nil err or failed counts as an error; context cancellation and deadline
// errors also increment their own counters. Unrecognized services are ignored.
func ObserveRequest(service string, duration time.Duration, err error, failed bool) {
	index := -1
	switch service {
	case "nss":
		index = 0
	case "dns":
		index = 1
	case "kerberos":
		index = 2
	case "autofs":
		index = 3
	case "ssh":
		index = 4
	case "sudo":
		index = 5
	case "infopipe":
		index = 6
	}
	if index < 0 {
		return
	}
	requestCounters.mu.Lock()
	defer requestCounters.mu.Unlock()
	stats := &requestCounters.services[index]
	stats.Count++
	if err != nil || failed {
		stats.Errors++
	}
	if errors.Is(err, context.DeadlineExceeded) {
		stats.Timeouts++
	}
	if errors.Is(err, context.Canceled) {
		stats.Canceled++
	}
	if duration > 0 {
		stats.TotalNS += uint64(duration)
	}
	bucket := 5
	for position, limit := range []time.Duration{time.Millisecond, 10 * time.Millisecond, 100 * time.Millisecond, time.Second, 5 * time.Second} {
		if duration <= limit {
			bucket = position
			break
		}
	}
	stats.Latency[bucket]++
}

// Requests copies the cumulative counters for each supported service,
// including services that have not recorded any requests.
func Requests() []RequestSnapshot {
	requestCounters.mu.Lock()
	defer requestCounters.mu.Unlock()
	return append([]RequestSnapshot(nil), requestCounters.services[:]...)
}
