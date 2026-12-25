package sssdifp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"
)

// MaxPacket is the maximum incoming D-Bus message size, including headers and
// padding, after bus authentication.
const MaxPacket = 128 << 10

// A generic transport disables Unix FD negotiation and bounds frames before
// godbus allocates their headers or bodies.
type boundedConn struct {
	net.Conn
	binary    atomic.Bool
	header    [16]byte
	offset    int
	left      uint64
	authBytes int
	timeout   time.Duration
	failed    func()
}

const (
	dbusAuthMaxBytes          = 4096
	dbusHeaderBytes           = 16
	dbusHeaderAlignPad        = 7
	dbusWireVersion           = 1
	dbusBodyLenOffset         = 4
	dbusHeaderFieldsLenOffset = 12
)

//nolint:gochecknoglobals // Immutable D-Bus SASL completion command bytes.
var dbusAuthBeginBytes = []byte("BEGIN\r\n")

func (c *boundedConn) Read(p []byte) (int, error) {
	if c == nil || c.Conn == nil {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	if !c.binary.Load() {
		if c.authBytes >= dbusAuthMaxBytes {
			return 0, errors.New("InfoPipe bus authentication exceeds bound")
		}
		maxRead := min(len(p), dbusAuthMaxBytes-c.authBytes)
		n, err := c.Conn.Read(p[:maxRead])
		if n < 0 || n > maxRead {
			return 0, errors.New("invalid InfoPipe authentication read count")
		}
		c.authBytes += n
		return n, busReadError("read InfoPipe bus authentication", err)
	}
	if c.offset == 0 && c.left == 0 {
		if err := c.readHeader(); err != nil {
			return 0, err
		}
	}
	if c.offset < dbusHeaderBytes {
		n := copy(p, c.header[c.offset:])
		c.offset += n
		if c.offset == dbusHeaderBytes && c.left == 0 {
			c.offset = 0
		}
		return n, nil
	}
	n, err := c.Conn.Read(p[:min(uint64(len(p)), c.left)])
	if n < 0 || n > len(p) || uint64(n) > c.left {
		return 0, errors.New("invalid InfoPipe frame read count")
	}
	c.left -= uint64(n)
	if c.left == 0 {
		c.offset = 0
	}
	return n, busReadError("read InfoPipe bus frame body", err)
}

func (c *boundedConn) readHeader() error {
	if _, err := io.ReadFull(c.Conn, c.header[:]); err != nil {
		return busReadError("read InfoPipe bus frame header", err)
	}
	var order binary.ByteOrder
	switch c.header[0] {
	case 'l':
		order = binary.LittleEndian
	case 'B':
		order = binary.BigEndian
	default:
		return errors.New("invalid InfoPipe bus byte order")
	}
	if c.header[3] != dbusWireVersion {
		return errors.New("unsupported InfoPipe bus wire version")
	}
	total := (uint64(dbusHeaderBytes) + uint64(order.Uint32(c.header[dbusHeaderFieldsLenOffset:])) + dbusHeaderAlignPad) &^ uint64(dbusHeaderAlignPad)
	total += uint64(order.Uint32(c.header[dbusBodyLenOffset:]))
	if total > MaxPacket {
		return errors.New("InfoPipe bus frame exceeds bound")
	}
	c.left = total - dbusHeaderBytes
	return nil
}

func busReadError(operation string, err error) error {
	if err == nil {
		return nil
	}
	// Pass EOF through unchanged: io.ReadFull and godbus compare sentinels directly.
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func (c *boundedConn) Write(p []byte) (int, error) {
	if c == nil || c.Conn == nil {
		return 0, net.ErrClosed
	}
	if !c.binary.Load() && bytes.Equal(p, dbusAuthBeginBytes) {
		c.binary.Store(true)
	}
	if err := c.SetWriteDeadline(time.Now().Add(c.timeout)); err != nil {
		if c.failed != nil {
			c.failed()
		}
		return 0, fmt.Errorf("set InfoPipe write deadline: %w", err)
	}
	n, err := c.Conn.Write(p)
	if err != nil {
		if c.failed != nil {
			c.failed()
		}
		return n, fmt.Errorf("write InfoPipe bus frame: %w", err)
	}
	return n, nil
}
