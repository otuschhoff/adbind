package stats

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"runtime"
	"runtime/metrics"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
)

const (
	diagnosticMaxConnections    = 16
	diagnosticReadHeaderTimeout = 2 * time.Second
	diagnosticIOTimeout         = 5 * time.Second
	diagnosticMaxHeaderBytes    = 8192
)

// ProcessSnapshot combines Go runtime metrics with OS resource accounting,
// including CPU seconds and platform-specific descriptor or handle counts.
type ProcessSnapshot struct {
	HeapBytes        uint64  `json:"go_heap_bytes"`
	HeapObjects      uint64  `json:"go_heap_objects"`
	GC               uint32  `json:"gc_cycles"`
	Goroutines       int     `json:"goroutines"`
	RSSBytes         uint64  `json:"rss_bytes"`
	FDs              int     `json:"file_descriptors,omitempty"`
	Handles          uint32  `json:"handles,omitempty"`
	UserCPUSeconds   float64 `json:"user_cpu_seconds"`
	SystemCPUSeconds float64 `json:"system_cpu_seconds"`
}

// Process samples Go runtime and OS resource usage. If OS accounting fails,
// the returned snapshot still contains the Go runtime metrics.
func Process() (ProcessSnapshot, error) {
	samples := [3]metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/gc/heap/objects:objects"},
		{Name: "/gc/cycles/total:gc-cycles"},
	}
	metrics.Read(samples[:])
	var heapBytes, heapObjects uint64
	var gcCycles uint32
	if samples[0].Value.Kind() == metrics.KindUint64 {
		heapBytes = samples[0].Value.Uint64()
	}
	if samples[1].Value.Kind() == metrics.KindUint64 {
		heapObjects = samples[1].Value.Uint64()
	}
	if samples[2].Value.Kind() == metrics.KindUint64 {
		cycles := samples[2].Value.Uint64()
		if cycles > math.MaxUint32 {
			cycles = math.MaxUint32
		}
		gcCycles = uint32(cycles)
	}
	result := ProcessSnapshot{HeapBytes: heapBytes, HeapObjects: heapObjects, GC: gcCycles, Goroutines: runtime.NumGoroutine()}
	err := processAccounting(&result)
	return result, err
}

// Observation is the JSON metrics response, combining caller-supplied service
// state with process, request, controller, and persistence snapshots.
type Observation struct {
	Requests     []RequestSnapshot         `json:"requests"`
	Live         bool                      `json:"live"`
	Ready        bool                      `json:"ready"`
	Generation   uint64                    `json:"generation"`
	Retired      int                       `json:"retired_generations"`
	Preparing    bool                      `json:"preparing"`
	ReloadFailed bool                      `json:"reload_failed"`
	Admission    netutil.AdmissionSnapshot `json:"admission"`
	Process      ProcessSnapshot           `json:"process"`
	DCs          []DCOperationSnapshot     `json:"dc_operations"`
	Persistence  persist.HealthSnapshot    `json:"persistence"`
	Runtime      any                       `json:"runtime,omitempty"`
}

// ObserverHandler serves GET /livez, /readyz, and /metrics as uncached JSON.
// The probe endpoints return HTTP 503 when their corresponding flag is false;
// /metrics returns HTTP 503 if process accounting fails.
// Pass the runtime's request counters, or nil to report zero request counts.
func (c *Collector) ObserverHandler(counters *RequestCounters, snapshot func() Observation) http.Handler {
	if snapshot == nil {
		snapshot = func() Observation { return Observation{} }
	}
	mux := http.NewServeMux()
	for _, path := range []string{"/livez", "/readyz", "/metrics"} {
		route := path
		mux.HandleFunc(route, func(writer http.ResponseWriter, request *http.Request) {
			if request.Method != http.MethodGet {
				writer.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			status := snapshot()
			writer.Header().Set("Content-Type", "application/json")
			writer.Header().Set("Cache-Control", "no-store")
			switch route {
			case "/livez":
				writeProbe(writer, status.Live, "{\"live\":true}\n", "{\"live\":false}\n")
			case "/readyz":
				writeProbe(writer, status.Ready, "{\"ready\":true}\n", "{\"ready\":false}\n")
			case "/metrics":
				c.writeMetrics(writer, status, counters)
			}
		})
	}
	return mux
}

func writeProbe(writer http.ResponseWriter, ok bool, okBody, failBody string) {
	body := okBody
	if !ok {
		writer.WriteHeader(http.StatusServiceUnavailable)
		body = failBody
	}
	if _, err := writer.Write([]byte(body)); err != nil {
		slog.Warn("write diagnostics probe failed")
	}
}

func (c *Collector) writeMetrics(writer http.ResponseWriter, status Observation, counters *RequestCounters) {
	process, err := Process()
	if err != nil {
		writer.WriteHeader(http.StatusServiceUnavailable)
		writeObservation(writer, map[string]string{"error": "process accounting unavailable"})
		return
	}
	status.Process, status.DCs = process, c.DCOperations()
	status.Requests = counters.Snapshot()
	status.Persistence = c.persistenceHealth()
	writeObservation(writer, status)
}

func (c *Collector) persistenceHealth() persist.HealthSnapshot {
	if c == nil {
		return (*persist.HealthTracker)(nil).Snapshot(false)
	}
	return c.health.Snapshot(c.store() != nil)
}

func writeObservation(writer http.ResponseWriter, payload any) {
	if err := json.NewEncoder(writer).Encode(payload); err != nil {
		// Custom runtime marshalers may include sensitive values in their errors.
		slog.Warn("write diagnostics response failed")
	}
}

// ListenLoopback opens a TCP listener on a literal loopback IP and port.
// The listener closes excess connections once 16 are active.
func ListenLoopback(address string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("parse diagnostics listener address: %w", err)
	}
	parsed := net.ParseIP(host)
	if parsed == nil || !parsed.IsLoopback() {
		return nil, errors.New("diagnostics requires a literal loopback address")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("listen for loopback diagnostics: %w", err)
	}
	return &diagnosticListener{Listener: listener, work: netutil.NewWork(netutil.Limits{MaxConnections: diagnosticMaxConnections})}, nil
}

type diagnosticListener struct {
	net.Listener
	work *netutil.Work
}
type diagnosticConn struct {
	net.Conn
	work *netutil.Work
	once sync.Once
}

func (connection *diagnosticConn) Close() error {
	var err error
	connection.once.Do(func() { err = connection.Conn.Close(); connection.work.Remove(connection.Conn) })
	if err != nil {
		return fmt.Errorf("close diagnostics connection: %w", err)
	}
	return nil
}

func (listener *diagnosticListener) Accept() (net.Conn, error) {
	for {
		connection, err := listener.Listener.Accept()
		if err != nil {
			// http.Server retries temporary net.Errors via a direct type assertion.
			return nil, &net.OpError{Op: "accept diagnostics connection", Addr: listener.Addr(), Err: err}
		}
		if listener.work.Add(connection) {
			return &diagnosticConn{Conn: connection, work: listener.work}, nil
		}
		if err := connection.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			slog.Warn("close excess diagnostics connection failed")
		}
	}
}

func (listener *diagnosticListener) Close() error {
	listener.work.Stop()
	if err := listener.Listener.Close(); err != nil {
		return fmt.Errorf("close diagnostics listener: %w", err)
	}
	return nil
}

// StartObserver serves diagnostics on a loopback listener in the background.
// It requires a context and snapshot callback. Canceling ctx or calling the
// returned stop function closes the server.
func (c *Collector) StartObserver(ctx context.Context, address string, counters *RequestCounters, snapshot func() Observation) (func() error, error) {
	if ctx == nil || snapshot == nil {
		return nil, errors.New("observer requires lifecycle and snapshot")
	}
	listener, err := ListenLoopback(address)
	if err != nil {
		return nil, err
	}
	service := &http.Server{
		Handler:           c.ObserverHandler(counters, snapshot),
		ReadHeaderTimeout: diagnosticReadHeaderTimeout,
		ReadTimeout:       diagnosticIOTimeout,
		WriteTimeout:      diagnosticIOTimeout,
		IdleTimeout:       diagnosticIOTimeout,
		MaxHeaderBytes:    diagnosticMaxHeaderBytes,
	}
	go func() {
		if err := service.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Warn("serve loopback diagnostics failed", "error", err)
		}
	}()
	closeService := func() error {
		if err := service.Close(); err != nil {
			return fmt.Errorf("close diagnostics server: %w", err)
		}
		return nil
	}
	stop := context.AfterFunc(ctx, func() {
		if err := closeService(); err != nil {
			slog.Warn("stop loopback diagnostics failed", "error", err)
		}
	})
	return func() error { stop(); return closeService() }, nil
}
