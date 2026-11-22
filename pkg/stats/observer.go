package stats

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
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
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	result := ProcessSnapshot{HeapBytes: memory.HeapAlloc, HeapObjects: memory.HeapObjects, GC: memory.NumGC, Goroutines: runtime.NumGoroutine()}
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
func ObserverHandler(snapshot func() Observation) http.Handler {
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
			if route == "/livez" {
				if !status.Live {
					writer.WriteHeader(http.StatusServiceUnavailable)
				}
				json.NewEncoder(writer).Encode(map[string]bool{"live": status.Live})
				return
			}
			if route == "/readyz" {
				if !status.Ready {
					writer.WriteHeader(http.StatusServiceUnavailable)
				}
				json.NewEncoder(writer).Encode(map[string]bool{"ready": status.Ready})
				return
			}
			process, err := Process()
			if err != nil {
				writer.WriteHeader(http.StatusServiceUnavailable)
				json.NewEncoder(writer).Encode(map[string]string{"error": "process accounting unavailable"})
				return
			}
			status.Process, status.DCs = process, DCOperations()
			status.Requests = Requests()
			status.Persistence = persist.Health()
			json.NewEncoder(writer).Encode(status)
		})
	}
	return mux
}

// ListenLoopback opens a TCP listener on a literal loopback IP and port.
// The listener closes excess connections once 16 are active.
func ListenLoopback(address string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	parsed := net.ParseIP(host)
	if parsed == nil || !parsed.IsLoopback() {
		return nil, fmt.Errorf("diagnostics requires a literal loopback address")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	return &diagnosticListener{Listener: listener, work: netutil.NewWork(netutil.Limits{MaxConnections: 16})}, nil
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
	return err
}

func (listener *diagnosticListener) Accept() (net.Conn, error) {
	for {
		connection, err := listener.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if listener.work.Add(connection) {
			return &diagnosticConn{Conn: connection, work: listener.work}, nil
		}
		connection.Close()
	}
}

func (listener *diagnosticListener) Close() error {
	listener.work.Stop()
	return listener.Listener.Close()
}

// StartObserver serves diagnostics on a loopback listener in the background.
// It requires a context and snapshot callback. Canceling ctx or calling the
// returned stop function closes the server.
func StartObserver(ctx context.Context, address string, snapshot func() Observation) (func() error, error) {
	if ctx == nil || snapshot == nil {
		return nil, fmt.Errorf("observer requires lifecycle and snapshot")
	}
	listener, err := ListenLoopback(address)
	if err != nil {
		return nil, err
	}
	service := &http.Server{Handler: ObserverHandler(snapshot), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	go service.Serve(listener)
	stop := context.AfterFunc(ctx, func() { service.Close() })
	return func() error { stop(); return service.Close() }, nil
}
