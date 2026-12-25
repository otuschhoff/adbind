package sssdifp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
)

type failedWriteConn struct {
	net.Conn
	cause error
}

func (c failedWriteConn) SetWriteDeadline(time.Time) error { return nil }
func (c failedWriteConn) Write([]byte) (int, error)        { return 2, c.cause }

func TestInfoPipeWritePreservesPartialAndRedactsCause(t *testing.T) {
	t.Parallel()
	cause := &os.PathError{Op: "write", Path: "/private/bus", Err: os.ErrPermission}
	var failed bool
	conn := &boundedConn{Conn: failedWriteConn{cause: cause}, failed: func() { failed = true }}
	n, err := conn.Write([]byte("frame"))
	got, ok := errors.AsType[*os.PathError](err)
	if n != 2 || !failed || !ok || got != cause {
		t.Fatalf("partial transport failure lost: n=%d failed=%t err=%v", n, failed, err)
	}
	public := publicError(err)
	if public == nil || public.Name != "org.freedesktop.DBus.Error.AccessDenied" ||
		len(public.Body) != 1 || public.Body[0] != "directory read denied" {
		t.Fatalf("unexpected public transport classification: %#v", public)
	}
}

type testConn struct{ *bytes.Reader }

func (c testConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c testConn) Close() error                     { return nil }
func (c testConn) LocalAddr() net.Addr              { return nil }
func (c testConn) RemoteAddr() net.Addr             { return nil }
func (c testConn) SetDeadline(time.Time) error      { return nil }
func (c testConn) SetReadDeadline(time.Time) error  { return nil }
func (c testConn) SetWriteDeadline(time.Time) error { return nil }

func TestInfoPipeFrameReadPreservesEOFSentinels(t *testing.T) {
	t.Parallel()

	t.Run("between frames", func(t *testing.T) {
		conn := &boundedConn{Conn: testConn{bytes.NewReader(nil)}}
		conn.binary.Store(true)
		if _, err := conn.Read(make([]byte, 16)); !errors.Is(err, io.EOF) || errors.Unwrap(err) != nil {
			t.Fatalf("read at frame boundary: got %v, want exact io.EOF", err)
		}
	})
	t.Run("partial header", func(t *testing.T) {
		conn := &boundedConn{Conn: testConn{bytes.NewReader([]byte{'l'})}}
		conn.binary.Store(true)
		if _, err := conn.Read(make([]byte, 16)); !errors.Is(err, io.ErrUnexpectedEOF) || errors.Unwrap(err) != nil {
			t.Fatalf("read partial frame header: got %v, want exact io.ErrUnexpectedEOF", err)
		}
	})
	t.Run("partial body", func(t *testing.T) {
		frame := make([]byte, 17)
		frame[0], frame[3] = 'l', 1
		binary.LittleEndian.PutUint32(frame[4:], 2)
		conn := &boundedConn{Conn: testConn{bytes.NewReader(frame)}}
		conn.binary.Store(true)
		if _, err := io.ReadFull(conn, make([]byte, 18)); err != io.ErrUnexpectedEOF {
			t.Fatalf("read partial frame body: got %v, want exact io.ErrUnexpectedEOF", err)
		}
	})
}

func TestInfoPipeFrameBoundsBeforeDecoderAllocation(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, size := range []int{16, MaxPacket, MaxPacket + 1} {
			raw := make([]byte, size)
			raw[0] = 'l'
			if order == binary.BigEndian {
				raw[0] = 'B'
			}
			raw[3] = 1
			order.PutUint32(raw[4:], querytest.WireSize32(t, size-16, 0))
			stream := append(append([]byte(nil), raw...), raw...)
			conn := &boundedConn{Conn: testConn{bytes.NewReader(stream)}}
			conn.binary.Store(true)
			if size > MaxPacket {
				if _, err := conn.Read(make([]byte, 1)); err == nil {
					t.Fatal("oversized announced length reached decoder")
				}
				continue
			}
			actual, err := io.ReadAll(conn)
			if err != nil || !bytes.Equal(actual, stream) {
				t.Fatal(order, size, len(actual), err)
			}
		}
	}
	raw := make([]byte, 16)
	raw[0] = 'l'
	raw[3] = 1
	binary.LittleEndian.PutUint32(raw[12:], ^uint32(0))
	conn := &boundedConn{Conn: testConn{bytes.NewReader(raw)}}
	conn.binary.Store(true)
	if _, err := conn.Read(make([]byte, 16)); err == nil {
		t.Fatal("header-field overflow")
	}
}

type negativeAuthConn struct{ net.Conn }

func (negativeAuthConn) Read([]byte) (int, error) { return -1, nil }

func TestInfoPipeBoundedConnNilAndNegativeAuthReadAndPathEscape(t *testing.T) {
	var nilConn *boundedConn
	if _, err := nilConn.Read(make([]byte, 4)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("nil boundedConn.Read err = %v, want net.ErrClosed", err)
	}
	if _, err := nilConn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("nil boundedConn.Write err = %v, want net.ErrClosed", err)
	}
	neg := &boundedConn{Conn: negativeAuthConn{}}
	if _, err := neg.Read(make([]byte, 4)); err == nil {
		t.Fatal("expected error for negative auth read count")
	}

	gotEsc := escape("corp-1.example.test")
	if gotEsc != "corp_2d1_2eexample_2etest" {
		t.Fatalf("escape = %q", gotEsc)
	}
	gotUnesc, err := unescape(gotEsc)
	if err != nil || gotUnesc != "corp-1.example.test" {
		t.Fatalf("unescape(%q) = (%q, %v)", gotEsc, gotUnesc, err)
	}
	if _, badErr := unescape("bad_zz"); badErr == nil {
		t.Fatal("expected error for invalid hex escape")
	}
}

func FuzzInfoPipeFrameBounds(f *testing.F) {
	f.Add([]byte{'l', 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, body []byte) {
		c := &boundedConn{Conn: testConn{bytes.NewReader(body)}}
		c.binary.Store(true)
		var sink [4096]byte
		for limit := 0; limit <= len(body)+16; {
			n, err := c.Read(sink[:])
			limit += n
			if err != nil {
				if errors.Is(err, io.EOF) {
					return
				}
				return
			}
			if n == 0 {
				t.Fatal("frame reader made no progress")
			}
		}
		t.Fatal("frame reader did not consume bounded input")
	})
}
