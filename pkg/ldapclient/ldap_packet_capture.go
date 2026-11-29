package ldapclient

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

type loggingConn struct {
	net.Conn
	rx *packetCapture
	tx *packetCapture
}

func newLoggingConn(conn net.Conn, dir string) net.Conn {
	return &loggingConn{
		Conn: conn,
		rx:   newPacketCapture("RX", dir),
		tx:   newPacketCapture("TX", dir),
	}
}

func (c *loggingConn) Close() error {
	return errors.Join(c.Conn.Close(), c.rx.Close(), c.tx.Close())
}

func (c *loggingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.rx.Log(b[:n])
	}
	return n, err
}

func (c *loggingConn) Write(b []byte) (int, error) {
	if len(b) > 0 {
		c.tx.Log(b)
	}
	n, err := c.Conn.Write(b)
	if err != nil {
		return n, c.writeError(err)
	}
	return n, nil
}

func (c *loggingConn) writeError(err error) *net.OpError {
	local, remote := c.LocalAddr(), c.RemoteAddr()
	network := ""
	if remote != nil {
		network = remote.Network()
	}
	return &net.OpError{Op: "write", Net: network, Source: local, Addr: remote, Err: err}
}

type packetCapture struct {
	direction string
	file      *logging.PrivateRecord
	mu        sync.Mutex
}

func newPacketCapture(direction, dir string) *packetCapture {
	file, _ := logging.NewPrivateRecord(dir, "ldap")
	return &packetCapture{direction: direction, file: file}
}

func (p *packetCapture) Log(data []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.file == nil {
		return
	}
	if _, err := fmt.Fprintf(p.file, "[%s] %s len=%d payload=omitted\n", time.Now().UTC().Format(time.RFC3339Nano), p.direction, len(data)); err != nil {
		if err := p.file.Close(); err != nil {
			logging.Warnf("Failed to close LDAP packet capture")
		}
		p.file = nil
	}
}

func (p *packetCapture) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.file != nil {
		err := p.file.Close()
		p.file = nil
		if err != nil {
			return fmt.Errorf("close LDAP packet capture: %w", err)
		}
	}
	return nil
}

func captureDir() string {
	return filepath.Join(os.TempDir(), fmt.Sprintf("adbind-ldap-%d", os.Geteuid()))
}
