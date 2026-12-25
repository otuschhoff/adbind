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
	// ErrCorrupt identifies failures to decode a persisted CBOR value.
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

type failureCategory uint8

const (
	failureClosed failureCategory = iota
	failureCorrupt
	failureUnavailable
	failureOther
	failureCategoryCount
)

func (area Area) diagnosticName() string {
	if area >= areaCount {
		return "unknown"
	}
	return [areaCount]string{
		UnknownArea:      "unknown",
		DNSSRV:           "dns_srv",
		DNSHost:          "dns_host",
		DNSWire:          "dns_wire",
		LDAPObject:       "ldap_object",
		LDAPIndex:        "ldap_index",
		DomainIndex:      "domain_index",
		StoreMaintenance: "store",
	}[area]
}

func (operation Operation) diagnosticName() string {
	if operation >= operationCount {
		return "unknown"
	}
	return [operationCount]string{
		UnknownOperation: "unknown",
		Read:             "read",
		Write:            "write",
		Delete:           "delete",
		Clear:            "clear",
		Hydrate:          "hydrate",
		Iterate:          "iterate",
		Prune:            "prune",
		Count:            "count",
	}[operation]
}

func (category failureCategory) diagnosticName() string {
	if category >= failureCategoryCount {
		return "other"
	}
	return [failureCategoryCount]string{
		failureClosed:      "closed",
		failureCorrupt:     "corrupt",
		failureUnavailable: "unavailable",
		failureOther:       "other",
	}[category]
}

const warningInterval = time.Minute

// FailureSnapshot counts process-lifetime failures for one area, operation, and error code.
type FailureSnapshot struct {
	Area      string `json:"area"`
	Operation string `json:"operation"`
	ErrorCode string `json:"error_code"`
	Failures  uint64 `json:"failures"`
}

// HealthSnapshot reports store availability and nonzero historical failure counts.
type HealthSnapshot struct {
	Enabled  bool              `json:"enabled"`
	Failures []FailureSnapshot `json:"failures"`
}

// HealthTracker owns cumulative persistence diagnostics independently of the
// lifetime of a store. Its zero value is ready to use.
type HealthTracker struct {
	logger *logging.Logger

	failures [areaCount][operationCount][failureCategoryCount]atomic.Uint64
	mu       sync.Mutex
	warnings [areaCount][operationCount]time.Time
}

// NewHealthTracker constructs a tracker that borrows logger.
func NewHealthTracker(logger *logging.Logger) *HealthTracker {
	return &HealthTracker{logger: logger}
}

// ReportFailure never attaches keys, payloads, or raw errors to diagnostics.
// Request cancellation is not a persistence failure. Other failures are counted;
// at most one warning per area/operation per minute
// is emitted, irrespective of cache key or error category.
func (tracker *HealthTracker) ReportFailure(area Area, operation Operation, err error) {
	if tracker == nil {
		return
	}
	if event, emit := tracker.record(area, operation, err, time.Now()); emit && tracker.logger != nil {
		if err := tracker.logger.Emit(event); err != nil {
			tracker.logger.Error("[PERSIST] Failed to emit bounded persistence diagnostic")
		}
	}
}

func (tracker *HealthTracker) record(area Area, operation Operation, err error, now time.Time) (logging.Event, bool) {
	if err == nil || cancellationOnly(err) {
		return logging.Event{}, false
	}
	if area >= areaCount {
		area = UnknownArea
	}
	if operation >= operationCount {
		operation = UnknownOperation
	}
	category := failureOther
	switch {
	case errors.Is(err, bolterrors.ErrDatabaseNotOpen):
		category = failureClosed
	case errors.Is(err, ErrCorrupt):
		category = failureCorrupt
	case errors.Is(err, ErrUnavailable):
		category = failureUnavailable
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
		Component: "persistence." + area.diagnosticName(), Outcome: operation.diagnosticName(),
		ErrorCode: category.diagnosticName(),
		Message:   "Persistent cache operation failed; consult persistence failure counters. Cache-backed completeness or durability is not assured.",
	}, emit
}

func cancellationOnly(err error) bool {
	// Follow single-cause wrappers, not joins: a cancellation joined with a
	// storage failure must not hide the failure.
	for cause := errors.Unwrap(err); cause != nil; cause = errors.Unwrap(err) {
		err = cause
	}
	if _, joined := err.(interface{ Unwrap() []error }); joined {
		return false
	}
	// Only the context sentinels count, not unrelated errors that claim a match.
	if _, customMatch := err.(interface{ Is(error) bool }); customMatch {
		return false
	}
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (tracker *HealthTracker) snapshot() []FailureSnapshot {
	result := make([]FailureSnapshot, 0)
	for area := range areaCount {
		for operation := range operationCount {
			for category := range failureCategoryCount {
				if count := tracker.failures[area][operation][category].Load(); count != 0 {
					result = append(result, FailureSnapshot{
						Area:      area.diagnosticName(),
						Operation: operation.diagnosticName(),
						ErrorCode: category.diagnosticName(),
						Failures:  count,
					})
				}
			}
		}
	}
	return result
}

// Snapshot reports historical failures, not a readiness probe. Enabled
// describes whether the runtime currently has an active store.
func (tracker *HealthTracker) Snapshot(enabled bool) HealthSnapshot {
	if tracker == nil {
		return HealthSnapshot{Enabled: enabled, Failures: []FailureSnapshot{}}
	}
	return HealthSnapshot{Enabled: enabled, Failures: tracker.snapshot()}
}
