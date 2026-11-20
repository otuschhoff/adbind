package stats

import (
	"context"
	"errors"
	"sync"
	"time"
)

type RequestSnapshot struct {
	Service  string    `json:"service"`
	Count    uint64    `json:"count"`
	Errors   uint64    `json:"errors"`
	Timeouts uint64    `json:"timeouts"`
	Canceled uint64    `json:"canceled"`
	TotalNS  uint64    `json:"total_ns"`
	Latency  [6]uint64 `json:"latency_buckets"`
}

var (
	requestMu    sync.Mutex
	requestStats = [...]RequestSnapshot{{Service: "nss"}, {Service: "dns"}, {Service: "kerberos"}, {Service: "autofs"}, {Service: "ssh"}, {Service: "sudo"}, {Service: "infopipe"}}
)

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
	requestMu.Lock()
	defer requestMu.Unlock()
	stats := &requestStats[index]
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
		stats.TotalNS += uint64(duration.Nanoseconds())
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

func Requests() []RequestSnapshot {
	requestMu.Lock()
	defer requestMu.Unlock()
	return append([]RequestSnapshot(nil), requestStats[:]...)
}
