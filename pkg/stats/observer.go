package stats

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"golang.org/x/sys/unix"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ProcessSnapshot struct {
	HeapBytes        uint64  `json:"go_heap_bytes"`
	HeapObjects      uint64  `json:"go_heap_objects"`
	GC               uint32  `json:"gc_cycles"`
	Goroutines       int     `json:"goroutines"`
	RSSBytes         uint64  `json:"rss_bytes"`
	FDs              int     `json:"file_descriptors"`
	UserCPUSeconds   float64 `json:"user_cpu_seconds"`
	SystemCPUSeconds float64 `json:"system_cpu_seconds"`
}

func Process() (ProcessSnapshot, error) {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	result := ProcessSnapshot{HeapBytes: memory.HeapAlloc, HeapObjects: memory.HeapObjects, GC: memory.NumGC, Goroutines: runtime.NumGoroutine()}
	raw, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return result, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 2 {
		return result, fmt.Errorf("invalid proc statm")
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return result, err
	}
	result.RSSBytes = pages * uint64(os.Getpagesize())
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return result, err
	}
	result.FDs = len(files)
	var usage unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &usage); err != nil {
		return result, err
	}
	result.UserCPUSeconds = float64(usage.Utime.Sec) + float64(usage.Utime.Usec)/1e6
	result.SystemCPUSeconds = float64(usage.Stime.Sec) + float64(usage.Stime.Usec)/1e6
	return result, nil
}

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
}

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
			json.NewEncoder(writer).Encode(status)
		})
	}
	return mux
}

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
