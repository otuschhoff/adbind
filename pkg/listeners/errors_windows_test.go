package listeners

import (
	"context"
	"net"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWinsockBindErrorsRemainRecoverable(t *testing.T) {
	for _, code := range []syscall.Errno{windows.WSAEACCES, windows.WSAEADDRINUSE, windows.WSAEADDRNOTAVAIL} {
		clock := newClock()
		s, err := Start(context.Background(), []Endpoint{endpoint("tcp")}, func(context.Context, Endpoint) (Bound, error) {
			return nil, &net.OpError{Op: "listen", Net: "tcp4", Err: code}
		}, Options{Clock: clock})
		if err != nil {
			t.Fatal(err)
		}
		nextTimer(t, clock)
		snapshot := s.Snapshot().Endpoints[0]
		if snapshot.State != "retrying" || snapshot.ErrorCode != uint64(code) {
			t.Fatalf("Winsock error lost its recovery policy/code: %+v", snapshot)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
