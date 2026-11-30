package ldapclient

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func TestPacketCaptureSharesRetentionAcrossConnections(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "private")
	var records logging.RecordRegistry
	open := func() net.Conn {
		left, right := net.Pipe()
		conn := newLoggingConn(nil, left, dir, &records)
		t.Cleanup(func() {
			if err := errors.Join(conn.Close(), right.Close()); err != nil {
				t.Error(err)
			}
		})
		return conn
	}
	first := open()
	var wg sync.WaitGroup
	for range logging.RecordMaxFiles/2 - 1 {
		wg.Go(func() { open() })
	}
	wg.Wait()
	blocked := open()
	if capture, ok := blocked.(*loggingConn); !ok || capture.rx.file != nil || capture.tx.file != nil {
		t.Fatal("capped connection unexpectedly owns a recording")
	}
	assertLDAPRecordCount(t, dir, logging.RecordMaxFiles)
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if capture, ok := open().(*loggingConn); !ok || capture.rx.file == nil || capture.tx.file == nil {
		t.Fatal("closing a connection did not free both recording slots")
	}
	assertLDAPRecordCount(t, dir, logging.RecordMaxFiles)
}

func assertLDAPRecordCount(t *testing.T, dir string, want int) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != want {
		t.Fatalf("LDAP recording count = %d, error %v; want %d", len(entries), err, want)
	}
}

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
	if deadlineErr := conn.SetReadDeadline(time.Now().Add(-time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	n, err = conn.Read(b[:])
	var readErr captureReadError
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &readErr) || !readErr.Timeout() ||
		dcrouter.ClassifyError(err) != dcrouter.FailureTimeout {
		t.Fatalf("read deadline = (%d, %v)", n, err)
	}
	if deadlineErr := conn.SetReadDeadline(time.Time{}); deadlineErr != nil {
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

type captureReadResult struct {
	net.Conn
	err error
}

func (c captureReadResult) Read(b []byte) (int, error) {
	return copy(b, "packet"), c.err
}

func TestPacketCapturePreservesPartialReadFailures(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		err  error
	}{
		{"joined EOF", errors.Join(io.EOF, io.ErrUnexpectedEOF)},
		{"unclassified failure", errors.New("unclassified read failure")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			left, right := net.Pipe()
			conn := &loggingConn{
				Conn: captureReadResult{Conn: left, err: tt.err},
				rx:   &packetCapture{},
				tx:   &packetCapture{},
			}
			t.Cleanup(func() {
				if err := errors.Join(conn.Close(), right.Close()); err != nil {
					t.Error(err)
				}
			})
			got, err := io.ReadAll(conn)
			if string(got) != "packet" || !errors.Is(err, tt.err) {
				t.Fatalf("read returned (%q, %v); want partial bytes and original failure", got, err)
			}
			if got, want := dcrouter.ClassifyError(err), dcrouter.ClassifyError(tt.err); got != want {
				t.Fatalf("wrapped read failure classified as %v; want %v", got, want)
			}
		})
	}
}
