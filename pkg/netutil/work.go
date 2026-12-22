package netutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// Framed query admission covers native winbind/SSSD frames and projection
// scratch; enumeration additionally reserves both bounded cursor slots.
const (
	FramedQueryConnectionBytes            int64 = 2 << 20
	FramedQueryEnumerationConnectionBytes int64 = 4 << 20
	// Netgroup census/projection scratch is additional to live identity cursors.
	FramedQueryNetgroupWorkingBytes int64 = 2 << 20
	// Each directory database owns census scratch and an independent cursor.
	FramedQueryDatabaseWorkingBytes int64 = 2 << 20
	// SubIDs validates complete allocation inventories, including other scopes.
	FramedQuerySubIDWorkingBytes       int64 = 6 << 20
	FramedQueryCertificateWorkingBytes int64 = 6 << 20
	// Autofs owns bounded map leases plus complete census/decode scratch.
	FramedQueryAutofsConnectionBytes int64 = 16 << 20
	FramedQuerySSHConnectionBytes    int64 = 8 << 20
	FramedQuerySudoConnectionBytes   int64 = 8 << 20
	InfoPipeRequestBytes             int64 = 2 << 20
	UserDBConnectionBytes            int64 = 8 << 20

	defaultMaxConnections        = 128
	defaultMaxWorkers            = 64
	defaultMaxBytes        int64 = 64 << 20
	defaultIOTimeout             = 5 * time.Second
	defaultRequestTimeout        = 5 * time.Second
	defaultShutdownTimeout       = 10 * time.Second
)

// Limits sets connection, worker, and reserved-byte caps and the timeouts for
// I/O, requests, and shutdown. Use [Limits.WithDefaults] for omitted values.
type Limits struct {
	MaxConnections  int           `yaml:"max_connections"`
	MaxWorkers      int           `yaml:"max_workers"`
	MaxBytes        int64         `yaml:"max_bytes"`
	IOTimeout       time.Duration `yaml:"io_timeout"`
	RequestTimeout  time.Duration `yaml:"request_timeout"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
}

// WithDefaults returns a copy with package defaults for nonpositive fields.
func (limits Limits) WithDefaults() Limits {
	if limits.MaxConnections <= 0 {
		limits.MaxConnections = defaultMaxConnections
	}
	if limits.MaxWorkers <= 0 {
		limits.MaxWorkers = defaultMaxWorkers
	}
	if limits.MaxBytes <= 0 {
		limits.MaxBytes = defaultMaxBytes
	}
	if limits.IOTimeout <= 0 {
		limits.IOTimeout = defaultIOTimeout
	}
	if limits.RequestTimeout <= 0 {
		limits.RequestTimeout = defaultRequestTimeout
	}
	if limits.ShutdownTimeout <= 0 {
		limits.ShutdownTimeout = defaultShutdownTimeout
	}
	return limits
}

// Work tracks admitted connections and worker reservations through shutdown.
// Construct it with [NewWork]. Stop cancels Context and closes tracked
// connections, but callers still have to remove connections and release work.
type Work struct {
	Limits              Limits
	Context             context.Context
	cancel              context.CancelFunc
	mu                  sync.Mutex
	stopped             bool
	connections         map[net.Conn]struct{}
	workers             int
	bytes               int64
	rejectedConnections uint64
	rejectedWork        uint64
	wg                  sync.WaitGroup
	stopOnce            sync.Once
	done                chan struct{}
}

// NewWork creates an empty tracker with defaulted limits and its own
// cancellable shutdown context.
func NewWork(limits Limits) *Work {
	ctx, cancel := context.WithCancel(context.Background())
	return &Work{Limits: limits.WithDefaults(), Context: ctx, cancel: cancel, connections: make(map[net.Conn]struct{}), done: make(chan struct{})}
}

// Add tracks conn for shutdown if admission is open, capacity remains, and
// conn is not already tracked. After success, the caller must call [Work.Remove].
// A rejection does not close conn.
func (work *Work) Add(conn net.Conn) bool {
	if work == nil || work.done == nil || conn == nil {
		return false
	}
	work.mu.Lock()
	defer work.mu.Unlock()
	if work.stopped || len(work.connections) >= work.Limits.MaxConnections {
		work.rejectedConnections++
		return false
	}
	if _, exists := work.connections[conn]; exists {
		return false
	}
	work.connections[conn] = struct{}{}
	work.wg.Add(1)
	return true
}

func closeConnSafe(conn net.Conn) {
	if conn == nil {
		return
	}
	defer func() { _ = recover() }()
	_ = conn.Close()
}

// Remove closes conn, ignoring close errors, and releases its slot if tracked.
func (work *Work) Remove(conn net.Conn) {
	if conn == nil {
		return
	}
	if work == nil || work.done == nil {
		closeConnSafe(conn)
		return
	}
	work.mu.Lock()
	_, exists := work.connections[conn]
	delete(work.connections, conn)
	work.mu.Unlock()
	if exists {
		defer work.wg.Done()
	}
	closeConnSafe(conn)
}

// Acquire reserves a worker slot and size bytes without waiting. It returns
// false after shutdown, for a negative size, or if either limit would be
// exceeded. Pair each successful call with [Work.Release].
func (work *Work) Acquire(size int64) bool {
	if work == nil || work.done == nil {
		return false
	}
	work.mu.Lock()
	defer work.mu.Unlock()
	if work.stopped || size < 0 || work.workers >= work.Limits.MaxWorkers || size > work.Limits.MaxBytes-work.bytes {
		work.rejectedWork++
		return false
	}
	work.workers++
	work.bytes += size
	work.wg.Add(1)
	return true
}

// Release frees one worker slot and the bytes reserved by a successful
// [Work.Acquire] call. Pass the same size exactly once.
func (work *Work) Release(size int64) {
	if work == nil || work.done == nil || size < 0 {
		return
	}
	work.mu.Lock()
	if work.workers <= 0 {
		work.mu.Unlock()
		return
	}
	work.workers--
	work.bytes = max(work.bytes-size, 0)
	work.mu.Unlock()
	work.wg.Done()
}

// Stop rejects new admissions, cancels Context, and closes tracked
// connections without waiting for connections and workers to drain.
// It ignores close errors and can be called repeatedly.
func (work *Work) Stop() {
	if work == nil || work.done == nil {
		return
	}
	work.stopOnce.Do(func() {
		work.mu.Lock()
		work.stopped = true
		if work.cancel != nil {
			work.cancel()
		}
		idle := len(work.connections) == 0 && work.workers == 0
		var connections []net.Conn
		if len(work.connections) > 0 {
			connections = make([]net.Conn, 0, len(work.connections))
			for conn := range work.connections {
				connections = append(connections, conn)
			}
		}
		work.mu.Unlock()
		for _, conn := range connections {
			closeConnSafe(conn)
		}
		if idle {
			close(work.done)
			return
		}
		go func() {
			work.wg.Wait()
			close(work.done)
		}()
	})
}

// Wait calls [Work.Stop], then waits for all tracked connections and
// reservations to drain. It returns an error if the shutdown timeout expires.
func (work *Work) Wait() error {
	if work == nil || work.done == nil {
		return nil
	}
	work.Stop()
	select {
	case <-work.done:
		return nil
	default:
	}
	timeout := work.Limits.ShutdownTimeout
	if timeout <= 0 {
		timeout = defaultShutdownTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-work.done:
		return nil
	case <-timer.C:
		return fmt.Errorf("shutdown exceeded %s", timeout)
	}
}

// WaitContext calls [Work.Stop], then waits for the tracker to drain or ctx
// to end, wrapping ctx.Err if the wait is interrupted. A nil ctx returns an
// error without stopping work.
func (work *Work) WaitContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("work shutdown requires context")
	}
	if work == nil || work.done == nil {
		return nil
	}
	work.Stop()
	select {
	case <-work.done:
		return nil
	default:
	}
	select {
	case <-work.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("wait for work shutdown: %w", ctx.Err())
	}
}

// Snapshot returns the current connection count, worker count, and reserved
// bytes, in that order.
func (work *Work) Snapshot() (int, int, int64) {
	if work == nil {
		return 0, 0, 0
	}
	work.mu.Lock()
	defer work.mu.Unlock()
	return len(work.connections), work.workers, work.bytes
}

// AdmissionSnapshot records current usage, cumulative rejection counts, and
// whether admission has stopped. QueueDepth is zero because Work does not queue.
type AdmissionSnapshot struct {
	Connections         int    `json:"connections"`
	Workers             int    `json:"workers"`
	ReservedBytes       int64  `json:"reserved_bytes"`
	RejectedConnections uint64 `json:"rejected_connections"`
	RejectedWork        uint64 `json:"rejected_work"`
	QueueDepth          int    `json:"queue_depth"`
	Stopped             bool   `json:"stopped"`
}

// Admission returns a consistent snapshot of usage and rejection counters.
func (work *Work) Admission() AdmissionSnapshot {
	if work == nil || work.done == nil {
		return AdmissionSnapshot{Stopped: true}
	}
	work.mu.Lock()
	defer work.mu.Unlock()
	return AdmissionSnapshot{
		Connections:         len(work.connections),
		Workers:             work.workers,
		ReservedBytes:       work.bytes,
		RejectedConnections: work.rejectedConnections,
		RejectedWork:        work.rejectedWork,
		Stopped:             work.stopped,
	}
}
