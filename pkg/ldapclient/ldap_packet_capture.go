package ldapclient

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func dialLDAPWithCapture(server string, useTLS bool) (*ldap.Conn, error) {
	addr := server
	if useTLS {
		addr = "ldaps://" + strings.TrimPrefix(server, "ldap://")
	}

	u, err := url.Parse(addr)
	if err != nil {
		return nil, ldap.NewError(ldap.ErrorNetwork, err)
	}

	host := u.Host
	if host == "" {
		host = u.Path
	}
	if !strings.Contains(host, ":") {
		if u.Scheme == "ldaps" || useTLS {
			host = net.JoinHostPort(host, "636")
		} else {
			host = net.JoinHostPort(host, "389")
		}
	}

	dialer := &net.Dialer{Timeout: ldap.DefaultTimeout}
	var rawConn net.Conn
	if u.Scheme == "ldaps" || useTLS {
		rawConn, err = tls.DialWithDialer(dialer, "tcp", host, &tls.Config{})
	} else {
		rawConn, err = dialer.Dial("tcp", host)
	}
	if err != nil {
		return nil, ldap.NewError(ldap.ErrorNetwork, err)
	}

	rawConn = newLoggingConn(rawConn, captureDir())

	conn := ldap.NewConn(rawConn, u.Scheme == "ldaps" || useTLS)
	conn.Start()
	return conn, nil
}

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
	err := c.Conn.Close()
	c.rx.Close()
	c.tx.Close()
	return err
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
	return c.Conn.Write(b)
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
		p.file.Close()
		p.file = nil
	}
}

func (p *packetCapture) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.file != nil {
		p.file.Close()
		p.file = nil
	}
}

func captureDir() string {
	return filepath.Join(os.TempDir(), fmt.Sprintf("adbind-ldap-%d", os.Geteuid()))
}
