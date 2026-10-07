package stats

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestObserverLifecycleAndIsolation(t *testing.T) {
	status := Observation{Live: true}
	handler := ObserverHandler(func() Observation { return status })
	for _, test := range []struct {
		path string
		code int
	}{{"/livez", 200}, {"/readyz", 503}, {"/debug/pprof/", 404}, {"/metrics", 200}} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, test.path, nil))
		if recorder.Code != test.code {
			t.Fatalf("%s status %d", test.path, recorder.Code)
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
			listener.Close()
			t.Fatalf("accepted %q", address)
		}
	}
	listener, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener.Close()
}

func TestDiagnosticListenerAdmissionAndDrain(t *testing.T) {
	raw, err := ListenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := raw.(*diagnosticListener)
	defer listener.Close()
	listener.work.Limits.MaxConnections = 1
	first, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	second, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, _ := listener.Accept()
		if connection != nil {
			connection.Close()
		}
	}()
	second.SetReadDeadline(time.Now().Add(time.Second))
	var buffer [1]byte
	if _, err := second.Read(buffer[:]); err == nil {
		t.Fatal("over-capacity diagnostic connection accepted")
	}
	listener.Close()
	accepted.Close()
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
	stop, err := StartObserver(ctx, "127.0.0.1:0", func() Observation { return Observation{} })
	if err != nil {
		t.Fatal(err)
	}
	stop()
}
