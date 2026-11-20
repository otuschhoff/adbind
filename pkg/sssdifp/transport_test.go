package sssdifp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type testConn struct{ *bytes.Reader }

func (c testConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c testConn) Close() error                     { return nil }
func (c testConn) LocalAddr() net.Addr              { return nil }
func (c testConn) RemoteAddr() net.Addr             { return nil }
func (c testConn) SetDeadline(time.Time) error      { return nil }
func (c testConn) SetReadDeadline(time.Time) error  { return nil }
func (c testConn) SetWriteDeadline(time.Time) error { return nil }

func TestInfoPipeFrameBoundsBeforeDecoderAllocation(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, size := range []int{16, MaxPacket, MaxPacket + 1} {
			raw := make([]byte, size)
			raw[0] = 'l'
			if order == binary.BigEndian {
				raw[0] = 'B'
			}
			raw[3] = 1
			order.PutUint32(raw[4:], uint32(size-16))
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
