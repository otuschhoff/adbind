package persist

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	bolterrors "go.etcd.io/bbolt/errors"

	"github.com/otuschhoff/adbind/pkg/logging"
)

var (
	// ErrCorrupt identifies failures to decode a persisted JSON value.
	ErrCorrupt = errors.New("persisted cache record is corrupt")
	// ErrUnavailable indicates that an operation requiring persistence has no usable store or bucket.
	ErrUnavailable = errors.New("cache persistence unavailable")
)

// Area identifies the cache subsystem used to group persistence failures.
type Area uint8

// These areas classify cache data and store maintenance in diagnostics.
const (
	UnknownArea Area = iota
	DNSSRV
	DNSHost
	DNSWire
	LDAPObject
	LDAPIndex
	DomainIndex
	StoreMaintenance
	areaCount
)

// Operation identifies the kind of work that failed in a cache area.
type Operation uint8

// These operations classify failures without exposing cache keys or values.
const (
	UnknownOperation Operation = iota
	Read
	Write
	Delete
	Clear
	Hydrate
	Iterate
	Prune
	Count
	operationCount
)

var (
	areaNames      = [...]string{"unknown", "dns_srv", "dns_host", "dns_wire", "ldap_object", "ldap_index", "domain_index", "store"}
	operationNames = [...]string{"unknown", "read", "write", "delete", "clear", "hydrate", "iterate", "prune", "count"}
	errorNames     = [...]string{"closed", "corrupt", "unavailable", "other"}
)

const warningInterval = time.Minute

// FailureSnapshot counts process-lifetime failures for one area, operation, and error code.
type FailureSnapshot struct {
	Area      string `json:"area"`
	Operation string `json:"operation"`
	ErrorCode string `json:"error_code"`
	Failures  uint64 `json:"failures"`
}

// HealthSnapshot reports whether the global store is configured and lists nonzero historical failure counts.
type HealthSnapshot struct {
	Enabled  bool              `json:"enabled"`
	Failures []FailureSnapshot `json:"failures"`
}

type healthTracker struct {
	failures [areaCount][operationCount][len(errorNames)]atomic.Uint64
	mu       sync.Mutex
	warnings [areaCount][operationCount]time.Time
}

var cacheHealth healthTracker

// ReportFailure never attaches keys, payloads, or raw errors to diagnostics.
// Request cancellation is not a persistence failure. Other failures are counted;
// at most one warning per area/operation per minute
// is emitted, irrespective of cache key or error category.
func ReportFailure(area Area, operation Operation, err error) {
	if event, emit := cacheHealth.record(area, operation, err, time.Now()); emit {
		if err := logging.Emit(event); err != nil {
			logging.Error("[PERSIST] Failed to emit bounded persistence diagnostic")
		}
	}
}

func (tracker *healthTracker) record(area Area, operation Operation, err error, now time.Time) (logging.Event, bool) {
	if err == nil || cancellationOnly(err) {
		return logging.Event{}, false
	}
	if area >= areaCount {
		area = UnknownArea
	}
	if operation >= operationCount {
		operation = UnknownOperation
	}
	category := 3
	switch {
	case errors.Is(err, bolterrors.ErrDatabaseNotOpen):
		category = 0
	case errors.Is(err, ErrCorrupt):
		category = 1
	case errors.Is(err, ErrUnavailable):
		category = 2
	}
	tracker.failures[area][operation][category].Add(1)
	tracker.mu.Lock()
	last := tracker.warnings[area][operation]
	emit := last.IsZero() || now.Sub(last) >= warningInterval
	if emit {
		tracker.warnings[area][operation] = now
	}
	tracker.mu.Unlock()
	return logging.Event{
		ID: logging.EventLegacy, Severity: logging.SevWarn,
		Component: "persistence." + areaNames[area], Outcome: operationNames[operation],
		ErrorCode: errorNames[category],
		Message:   "Persistent cache operation failed; consult persistence failure counters. Cache-backed completeness or durability is not assured.",
	}, emit
}

func cancellationOnly(err error) bool {
	// Follow single-cause wrappers, not joins: a cancellation joined with a
	// storage failure must not hide the failure.
	for ; err != nil; err = errors.Unwrap(err) {
		if err == context.Canceled || err == context.DeadlineExceeded {
			return true
		}
	}
	return false
}

func (tracker *healthTracker) snapshot() []FailureSnapshot {
	result := make([]FailureSnapshot, 0)
	for area := Area(0); area < areaCount; area++ {
		for operation := Operation(0); operation < operationCount; operation++ {
			for category, name := range errorNames {
				if count := tracker.failures[area][operation][category].Load(); count != 0 {
					result = append(result, FailureSnapshot{areaNames[area], operationNames[operation], name, count})
				}
			}
		}
	}
	return result
}

// Health reports historical process-lifetime failures, not a readiness probe.
func Health() HealthSnapshot {
	return HealthSnapshot{Enabled: Global() != nil, Failures: cacheHealth.snapshot()}
}
