package ldapclient

import (
	"errors"
	"fmt"
	"io"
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

func newLoggingConn(appLogger *logging.Logger, conn net.Conn, dir string, records *logging.RecordRegistry) net.Conn {
	return &loggingConn{
		Conn: conn,
		rx:   newPacketCapture(appLogger, "RX", dir, records),
		tx:   newPacketCapture(appLogger, "TX", dir, records),
	}
}

func (c *loggingConn) Close() error {
	return errors.Join(c.Conn.Close(), c.rx.Close(), c.tx.Close())
}

func (c *loggingConn) Read(b []byte) (int, error) {
	var reader io.Reader = c.Conn
	n, err := reader.Read(b)
	if n > 0 {
		c.rx.Log(b[:n])
	}
	// io.Reader consumers such as io.ReadAll require a bare EOF.
	if err == io.EOF {
		return n, io.EOF
	}
	if err != nil {
		// Adding a net.OpError here would make otherwise unclassified failures
		// look retryable to the controller router.
		if networkErr, ok := errors.AsType[net.Error](err); ok {
			return n, captureReadError{cause: err, transportError: networkErr}
		}
		return n, fmt.Errorf("read LDAP transport: %w", err)
	}
	return n, nil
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

type transportError = net.Error

type captureReadError struct {
	cause error
	transportError
}

func (e captureReadError) Error() string { return "read LDAP transport: " + e.cause.Error() }
func (e captureReadError) Unwrap() error { return e.cause }

func (c *loggingConn) writeError(err error) *net.OpError {
	local, remote := c.LocalAddr(), c.RemoteAddr()
	network := ""
	if remote != nil {
		network = remote.Network()
	}
	return &net.OpError{Op: "write", Net: network, Source: local, Addr: remote, Err: err}
}

type packetCapture struct {
	logger *logging.Logger

	direction string
	file      *logging.PrivateRecord
	mu        sync.Mutex
}

func newPacketCapture(appLogger *logging.Logger, direction, dir string, records *logging.RecordRegistry) *packetCapture {
	// Recording is best-effort: a full or unavailable directory must not
	// interfere with LDAP traffic.
	file, _ := records.NewPrivateRecord(dir, "ldap")
	return &packetCapture{logger: appLogger, direction: direction, file: file}
}

func (p *packetCapture) Log(data []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.file == nil {
		return
	}
	if _, err := fmt.Fprintf(p.file, "[%s] %s len=%d payload=omitted\n", time.Now().UTC().Format(time.RFC3339Nano), p.direction, len(data)); err != nil {
		if err := p.file.Close(); err != nil && p.logger != nil {
			p.logger.Warnf("Failed to close LDAP packet capture")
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
