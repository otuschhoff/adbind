package stats

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestObserverLifecycleAndIsolation(t *testing.T) {
	status := Observation{Live: true}
	var counters RequestCounters
	counters.ObserveRequest("dns", time.Millisecond, context.Canceled, false)
	metrics := new(Collector)
	metrics.ObserveDCTCPHandshake("dc.example.test", "ldap_dial", time.Millisecond, nil)
	isolated := new(Collector)
	isolated.ObserveDCTCPHandshake("other.example.test", "ldap_dial", time.Second, nil)
	handler := metrics.ObserverHandler(&counters, func() Observation { return status })
	for _, test := range []struct {
		path string
		code int
	}{{"/livez", 200}, {"/readyz", 503}, {"/debug/pprof/", 404}, {"/metrics", 200}} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, test.path, nil))
		if recorder.Code != test.code {
			t.Fatalf("%s status %d", test.path, recorder.Code)
		}
		if test.path == "/metrics" {
			var got Observation
			if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Requests) != 7 || got.Requests[1].Service != "dns" || got.Requests[1].Count != 1 || got.Requests[1].Canceled != 1 {
				t.Fatalf("unexpected request metrics: %+v", got.Requests)
			}
			if len(got.DCs) != 1 || got.DCs[0].DC != "dc.example.test" || got.DCs[0].Count != 1 {
				t.Fatalf("unexpected controller metrics: %+v", got.DCs)
			}
		}
	}
	status.Ready = true
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if recorder.Code != 200 {
		t.Fatal("ready did not recover")
	}
	status.Live, status.Ready = false, false
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/livez", nil))
	if recorder.Code != 503 {
		t.Fatal("closed process appears live")
	}
}

func TestDiagnosticsRejectNonLoopback(t *testing.T) {
	for _, address := range []string{"0.0.0.0:0", ":0", "localhost:0", "[::]:0", "192.0.2.1:0"} {
		listener, err := ListenLoopback(address)
		if err == nil {
			if closeErr := listener.Close(); closeErr != nil {
				t.Error(closeErr)
			}
			t.Fatalf("accepted %q", address)
		}
	}
	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := listener.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
}

type diagnosticAcceptError struct{ net.Listener }

func (diagnosticAcceptError) Accept() (net.Conn, error) {
	return nil, &net.DNSError{Err: "fixture timeout", IsTimeout: true, IsTemporary: true}
}

func (diagnosticAcceptError) Addr() net.Addr { return &net.TCPAddr{} }

func TestDiagnosticAcceptPreservesTemporaryError(t *testing.T) {
	listener := &diagnosticListener{Listener: diagnosticAcceptError{}}
	_, err := listener.Accept()
	retry, ok := err.(interface{ Temporary() bool })
	var original *net.DNSError
	if !ok || !retry.Temporary() || !errors.As(err, &original) || !original.Timeout() {
		t.Fatalf("accept error lost retry semantics or cause: %v", err)
	}
}

func TestDiagnosticListenerAdmissionAndDrain(t *testing.T) {
	raw, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, ok := raw.(*diagnosticListener)
	if !ok {
		t.Fatalf("expected diagnostics listener, got %T", raw)
	}
	t.Cleanup(func() {
		if closeErr := listener.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Error(closeErr)
		}
	})
	listener.work.Limits.MaxConnections = 1
	first, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := first.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := accepted.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Error(closeErr)
		}
	})
	second, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := second.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, acceptErr := listener.Accept()
		if connection != nil {
			if closeErr := connection.Close(); closeErr != nil {
				t.Error(closeErr)
			}
			t.Error("over-capacity connection was accepted")
		} else if !errors.Is(acceptErr, net.ErrClosed) {
			t.Errorf("accept returned unexpected error: %v", acceptErr)
		}
	}()
	t.Cleanup(func() {
		if closeErr := listener.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Error(closeErr)
		}
		<-done
	})
	if deadlineErr := second.SetReadDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	var buffer [1]byte
	if _, err := second.Read(buffer[:]); err == nil {
		t.Fatal("over-capacity diagnostic connection accepted")
	}
	if closeErr := listener.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if closeErr := accepted.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
		t.Fatal(closeErr)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("listener accept did not drain")
	}
	if status := listener.work.Admission(); status.Connections != 0 || status.RejectedConnections == 0 {
		t.Fatalf("diagnostic resources: %+v", status)
	}
}

func TestObserverOwnsLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stop, err := new(Collector).StartObserver(ctx, "127.0.0.1:0", nil, func() Observation { return Observation{} })
	if err != nil {
		t.Fatal(err)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}
