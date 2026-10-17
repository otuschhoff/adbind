package netutil

import (
	"context"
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
)

type Limits struct {
	MaxConnections  int           `yaml:"max_connections"`
	MaxWorkers      int           `yaml:"max_workers"`
	MaxBytes        int64         `yaml:"max_bytes"`
	IOTimeout       time.Duration `yaml:"io_timeout"`
	RequestTimeout  time.Duration `yaml:"request_timeout"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
}

func (limits Limits) WithDefaults() Limits {
	if limits.MaxConnections <= 0 {
		limits.MaxConnections = 128
	}
	if limits.MaxWorkers <= 0 {
		limits.MaxWorkers = 64
	}
	if limits.MaxBytes <= 0 {
		limits.MaxBytes = 64 << 20
	}
	if limits.IOTimeout <= 0 {
		limits.IOTimeout = 5 * time.Second
	}
	if limits.RequestTimeout <= 0 {
		limits.RequestTimeout = 5 * time.Second
	}
	if limits.ShutdownTimeout <= 0 {
		limits.ShutdownTimeout = 10 * time.Second
	}
	return limits
}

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

func NewWork(limits Limits) *Work {
	ctx, cancel := context.WithCancel(context.Background())
	return &Work{Limits: limits.WithDefaults(), Context: ctx, cancel: cancel, connections: make(map[net.Conn]struct{}), done: make(chan struct{})}
}

func (work *Work) Add(conn net.Conn) bool {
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

func (work *Work) Remove(conn net.Conn) {
	conn.Close()
	work.mu.Lock()
	_, exists := work.connections[conn]
	delete(work.connections, conn)
	work.mu.Unlock()
	if exists {
		work.wg.Done()
	}
}

func (work *Work) Acquire(size int64) bool {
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

func (work *Work) Release(size int64) {
	work.mu.Lock()
	work.workers--
	work.bytes -= size
	work.mu.Unlock()
	work.wg.Done()
}

func (work *Work) Stop() {
	work.stopOnce.Do(func() {
		work.mu.Lock()
		work.stopped = true
		work.cancel()
		connections := make([]net.Conn, 0, len(work.connections))
		for conn := range work.connections {
			connections = append(connections, conn)
		}
		work.mu.Unlock()
		for _, conn := range connections {
			conn.Close()
		}
		go func() { work.wg.Wait(); close(work.done) }()
	})
}

func (work *Work) Wait() error {
	work.Stop()
	select {
	case <-work.done:
		return nil
	default:
	}
	timer := time.NewTimer(work.Limits.ShutdownTimeout)
	defer timer.Stop()
	select {
	case <-work.done:
		return nil
	case <-timer.C:
		return fmt.Errorf("shutdown exceeded %s", work.Limits.ShutdownTimeout)
	}
}

func (work *Work) WaitContext(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("work shutdown requires context")
	}
	work.Stop()
	select {
	case <-work.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (work *Work) Snapshot() (int, int, int64) {
	work.mu.Lock()
	defer work.mu.Unlock()
	return len(work.connections), work.workers, work.bytes
}

type AdmissionSnapshot struct {
	Connections         int    `json:"connections"`
	Workers             int    `json:"workers"`
	ReservedBytes       int64  `json:"reserved_bytes"`
	RejectedConnections uint64 `json:"rejected_connections"`
	RejectedWork        uint64 `json:"rejected_work"`
	QueueDepth          int    `json:"queue_depth"`
	Stopped             bool   `json:"stopped"`
}

func (work *Work) Admission() AdmissionSnapshot {
	work.mu.Lock()
	defer work.mu.Unlock()
	return AdmissionSnapshot{Connections: len(work.connections), Workers: work.workers, ReservedBytes: work.bytes, RejectedConnections: work.rejectedConnections, RejectedWork: work.rejectedWork, Stopped: work.stopped}
}
