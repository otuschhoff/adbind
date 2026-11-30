//go:build !windows

package server

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

type transientAcceptError struct{}

func (transientAcceptError) Error() string { return "synthetic temporary accept failure" }

func (transientAcceptError) Timeout() bool { return false }

func (transientAcceptError) Temporary() bool { return true }

type failingListener struct {
	mu        sync.Mutex
	failures  []error
	calls     int
	exhausted chan struct{}
	closed    chan struct{}
	once      sync.Once
}

func (l *failingListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	l.calls++
	if len(l.failures) > 0 {
		err := l.failures[0]
		l.failures = l.failures[1:]
		l.mu.Unlock()
		return nil, err
	}
	select {
	case <-l.exhausted:
	default:
		close(l.exhausted)
	}
	l.mu.Unlock()
	<-l.closed
	return nil, net.ErrClosed
}

func (l *failingListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *failingListener) Addr() net.Addr { return &net.UnixAddr{Name: "synthetic", Net: "unix"} }

func TestAcceptLoopSurfacesPermanentFailureAfterBoundedRetries(t *testing.T) {
	permanent := errors.New("synthetic permanent accept failure")
	acceptErr := &net.OpError{Op: "accept", Net: "unix", Err: permanent}
	listener := &failingListener{
		failures:  []error{transientAcceptError{}, transientAcceptError{}, acceptErr},
		exhausted: make(chan struct{}), closed: make(chan struct{}),
	}
	server, err := NewServerWithListener(nil, "unused", &mockHandler{}, listener)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := server.Stop(); err != nil {
			t.Error(err)
		}
	}()
	done := make(chan error, 1)
	go func() { done <- server.Start() }()
	select {
	case err := <-done:
		if !errors.Is(err, permanent) {
			t.Fatalf("lost accept cause: %v", err)
		}
		var got *net.OpError
		if !errors.As(err, &got) || got != acceptErr {
			t.Fatalf("lost typed accept error: %v", err)
		}
	case <-listener.exhausted:
		t.Fatal("permanent accept error was retried")
	case <-time.After(time.Second):
		t.Fatal("accept failure did not terminate")
	}
	listener.mu.Lock()
	defer listener.mu.Unlock()
	if listener.calls != 3 {
		t.Fatalf("accept calls=%d, want 3", listener.calls)
	}
}

func TestAcceptRetryIsInterruptedByStop(t *testing.T) {
	listener := &failingListener{
		failures:  []error{transientAcceptError{}},
		exhausted: make(chan struct{}), closed: make(chan struct{}),
	}
	server, err := NewServerWithListener(nil, "unused", &mockHandler{}, listener)
	if err != nil {
		t.Fatal(err)
	}
	server.work.Stop()
	if err := server.acceptLoop(listener); err != nil {
		t.Fatal(err)
	}
	listener.mu.Lock()
	defer listener.mu.Unlock()
	if listener.calls != 1 {
		t.Fatalf("stopped retry admitted another accept: %d", listener.calls)
	}
}
