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

// RequestCounters accumulates request measurements for one runtime. Its zero
// value is ready to use; a nil receiver disables recording.
type RequestCounters struct {
	mu       sync.Mutex
	services [7]RequestSnapshot
}

const (
	requestNSS = iota
	requestDNS
	requestKerberos
	requestAutofs
	requestSSH
	requestSudo
	requestInfoPipe
)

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
	c.mu.Lock()
	defer c.mu.Unlock()
	stats := &c.services[index]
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

// Snapshot copies the cumulative counters for each supported service,
// including services that have not recorded any requests.
func (c *RequestCounters) Snapshot() []RequestSnapshot {
	var snapshot [7]RequestSnapshot
	if c != nil {
		c.mu.Lock()
		snapshot = c.services
		c.mu.Unlock()
	}
	snapshot[requestNSS].Service = "nss"
	snapshot[requestDNS].Service = "dns"
	snapshot[requestKerberos].Service = "kerberos"
	snapshot[requestAutofs].Service = "autofs"
	snapshot[requestSSH].Service = "ssh"
	snapshot[requestSudo].Service = "sudo"
	snapshot[requestInfoPipe].Service = "infopipe"
	return snapshot[:]
}
