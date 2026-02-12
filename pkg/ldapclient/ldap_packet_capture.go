package ldapclient

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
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

	rxPath, txPath := capturePaths()
	rawConn = newLoggingConn(rawConn, rxPath, txPath)

	conn := ldap.NewConn(rawConn, u.Scheme == "ldaps" || useTLS)
	conn.Start()
	return conn, nil
}

type loggingConn struct {
	net.Conn
	rx *packetCapture
	tx *packetCapture
}

func newLoggingConn(conn net.Conn, rxPath, txPath string) net.Conn {
	return &loggingConn{
		Conn: conn,
		rx:   newPacketCapture("RX", rxPath),
		tx:   newPacketCapture("TX", txPath),
	}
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
	file      *os.File
	mu        sync.Mutex
}

func newPacketCapture(direction, path string) *packetCapture {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return &packetCapture{direction: direction, file: os.Stdout}
	}
	return &packetCapture{direction: direction, file: file}
}

func (p *packetCapture) Log(data []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()

	timestamp := time.Now().Format(time.RFC3339Nano)
	_, _ = fmt.Fprintf(p.file, "[%s] %s len=%d\n", timestamp, p.direction, len(data))
	_, _ = io.WriteString(p.file, hexDump(data))
	_, _ = io.WriteString(p.file, "\n")

	pkt := ber.DecodePacket(data)
	if pkt != nil {
		_, _ = fmt.Fprintf(p.file, "[BER] class=%s type=%s tag=%d children=%d\n\n",
			classString(pkt.ClassType), typeString(pkt.TagType), pkt.Tag, len(pkt.Children))
	}
}

func capturePaths() (string, string) {
	timestamp := time.Now().Format("20060102-150405")
	pid := os.Getpid()
	base := fmt.Sprintf("adbind-ldap-%s-%d", timestamp, pid)
	return filepath.Join(os.TempDir(), base+"-rx.log"), filepath.Join(os.TempDir(), base+"-tx.log")
}

func hexDump(data []byte) string {
	const width = 16
	var b strings.Builder
	for i := 0; i < len(data); i += width {
		end := i + width
		if end > len(data) {
			end = len(data)
		}
		chunk := data[i:end]
		fmt.Fprintf(&b, "%04x  ", i)
		for j := 0; j < width; j++ {
			if i+j < len(data) {
				fmt.Fprintf(&b, "%02x ", data[i+j])
			} else {
				b.WriteString("   ")
			}
		}
		b.WriteString(" ")
		for _, c := range chunk {
			if c >= 32 && c <= 126 {
				b.WriteByte(c)
			} else {
				b.WriteByte('.')
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func classString(class ber.Class) string {
	switch class {
	case ber.ClassUniversal:
		return "Universal"
	case ber.ClassApplication:
		return "Application"
	case ber.ClassContext:
		return "Context"
	case ber.ClassPrivate:
		return "Private"
	default:
		return "Unknown"
	}
}

func typeString(t ber.Type) string {
	switch t {
	case ber.TypePrimitive:
		return "Primitive"
	case ber.TypeConstructed:
		return "Constructed"
	default:
		return "Unknown"
	}
}
