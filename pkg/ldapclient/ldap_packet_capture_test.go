package ldapclient

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestPacketCapturePreservesTransportErrorSemantics(t *testing.T) {
	t.Parallel()

	left, right := net.Pipe()
	conn := &loggingConn{Conn: left, rx: &packetCapture{}, tx: &packetCapture{}}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := conn.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	n, err := conn.Write(b[:])
	var op *net.OpError
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &op) || !op.Timeout() || op.Op != "write" {
		t.Fatalf("write deadline = (%d, %v)", n, err)
	}
	if deadlineErr := conn.SetWriteDeadline(time.Time{}); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	if closeErr := right.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if body, readErr := io.ReadAll(conn); len(body) != 0 || readErr != nil {
		t.Fatalf("read to EOF after peer close = (%q, %v)", body, readErr)
	}
	n, err = conn.Write(b[:])
	if n != 0 || !errors.Is(err, io.ErrClosedPipe) || !errors.As(err, &op) || op.Op != "write" {
		t.Fatalf("write after peer close = (%d, %v)", n, err)
	}
}
