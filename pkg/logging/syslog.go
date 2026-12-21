package logging

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// SyslogOptions selects a host:port destination and TCP or verified TLS
// transport. Empty Transport uses TCP; empty Hostname uses the OS hostname.
type SyslogOptions struct {
	Address   string
	Transport string
	Hostname  string
	TLS       *tls.Config
}

// ErrSyslogTLS identifies a failed TLS handshake. The sink does not retry over plaintext.
var ErrSyslogTLS = errors.New("syslog TLS handshake failed; plaintext fallback is prohibited")

// SyslogSink owns one connection on its dispatcher worker. It never registers
// listeners, falls back to UDP/plaintext, or spools failed records.
type SyslogSink struct {
	opts      SyslogOptions
	conn      net.Conn
	connected atomic.Bool
	closed    bool
	procid    string
}

const (
	maxSyslogHostnameLen = 255
	maxSyslogAddressLen  = 320
	maxSyslogDNSNameLen  = 253
	maxSyslogDNSLabelLen = 63
	maxSyslogProcIDLen   = 32
	syslogDaemonFacility = 3
	syslogWriteTimeout   = 2 * time.Second
	syslogKeepAlive      = 30 * time.Second
)

func syslogHostname(host string) bool {
	if host == "" || len(host) > maxSyslogHostnameLen {
		return false
	}
	for _, c := range host {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.':
		default:
			return false
		}
	}
	return true
}

// ValidateSyslogAddress checks a bounded host:port destination without DNS
// resolution and returns the host without port or IPv6 brackets.
func ValidateSyslogAddress(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	number, numberErr := strconv.Atoi(port)
	if err != nil || numberErr != nil || number < 1 || number > 65535 || len(address) > maxSyslogAddressLen {
		return "", errors.New("syslog requires a bounded host:port destination")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.Unmap() == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return "", errors.New("syslog requires a unicast destination")
		}
		return host, nil
	}
	name := strings.TrimSuffix(host, ".")
	if !syslogHostname(name) || len(name) > maxSyslogDNSNameLen {
		return "", errors.New("invalid syslog destination hostname")
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > maxSyslogDNSLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid syslog destination DNS label")
		}
	}
	return host, nil
}

// NewSyslogSink validates the destination, sender identity, and TLS settings.
// It opens no connection until the first write.
func NewSyslogSink(opts SyslogOptions) (*SyslogSink, error) {
	host, err := ValidateSyslogAddress(opts.Address)
	if err != nil {
		return nil, err
	}
	if opts.Transport == "" {
		opts.Transport = "tcp"
	}
	if opts.Transport != "tcp" && opts.Transport != "tls" {
		return nil, errors.New("syslog transport must be tcp or tls")
	}
	if opts.Hostname == "" {
		opts.Hostname, err = os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("determine syslog host identity: %w", err)
		}
	}
	if !syslogHostname(opts.Hostname) {
		return nil, errors.New("syslog requires an ASCII host identity")
	}
	if opts.Transport == "tcp" && opts.TLS != nil {
		return nil, errors.New("plaintext syslog must not contain TLS settings")
	}
	if opts.Transport == "tls" {
		opts.TLS, err = syslogTLSConfig(opts.TLS, host)
		if err != nil {
			return nil, err
		}
	}
	return &SyslogSink{opts: opts, procid: strconv.Itoa(os.Getpid())}, nil
}

func syslogTLSConfig(input *tls.Config, host string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if input != nil {
		cfg = input.Clone()
	}
	if cfg.InsecureSkipVerify || cfg.MinVersion != 0 && cfg.MinVersion < tls.VersionTLS12 ||
		cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS12 || cfg.Renegotiation != tls.RenegotiateNever {
		return nil, errors.New("syslog TLS requires verified TLS 1.2 or newer without renegotiation")
	}
	if cfg.ServerName != "" && !strings.EqualFold(strings.TrimSuffix(cfg.ServerName, "."), strings.TrimSuffix(host, ".")) {
		return nil, errors.New("syslog TLS server identity must match the destination")
	}
	cfg.MinVersion, cfg.ServerName = max(cfg.MinVersion, tls.VersionTLS12), host
	if cfg.RootCAs != nil {
		cfg.RootCAs = cfg.RootCAs.Clone()
	}
	return cfg, nil
}

// Description reports the configured destination and whether it uses plaintext TCP.
func (s *SyslogSink) Description() SinkDescription {
	if s == nil {
		return SinkDescription{}
	}
	return SinkDescription{Destination: s.opts.Address, Transport: s.opts.Transport, Plaintext: s.opts.Transport == "tcp"}
}

// Connected reports whether the sink has an open connection, not whether the
// peer is reachable or has received a record.
func (s *SyslogSink) Connected() bool {
	if s == nil {
		return false
	}
	return s.connected.Load()
}

// FormatSyslog encodes the event as an octet-counted RFC 5424 frame with a
// JSON message. It requires an ASCII hostname and a numeric process ID.
func FormatSyslog(record Record, hostname, procid string) (string, error) {
	if !syslogHostname(hostname) || procid == "" || len(procid) > maxSyslogProcIDLen {
		return "", errors.New("invalid syslog header identity")
	}
	for _, c := range procid {
		if c < '0' || c > '9' {
			return "", errors.New("invalid syslog process identity")
		}
	}
	normalized, err := EncodeEvent(record.Event)
	if err != nil {
		return "", err
	}
	record = normalized
	// daemon facility (3), shared severity, RFC5424 version 1. All metadata is
	// in the versioned JSON MSG, avoiding an invented enterprise SD-ID.
	header := fmt.Sprintf("<%d>1 %s %s adbind %s event-%d - ", syslogDaemonFacility*8+int(record.Event.Severity),
		record.Event.Timestamp.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano), hostname, procid, record.Event.ID)
	bounded, err := encodeEventLimit(record.Event, MaxEventBytes-len(header)-3+1)
	if err != nil {
		return "", err
	}
	message := header + "\xef\xbb\xbf" + strings.TrimSuffix(bounded.Line, "\n")
	return strconv.Itoa(len(message)) + " " + message, nil
}

func (s *SyslogSink) disconnect() error {
	s.connected.Store(false)
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	if err != nil {
		return fmt.Errorf("close syslog connection: %w", err)
	}
	return nil
}

func (s *SyslogSink) Write(ctx context.Context, record Record) error {
	if s == nil || s.closed {
		return os.ErrClosed
	}
	if ctx == nil {
		return errors.New("syslog write requires context")
	}
	frame, err := FormatSyslog(record, s.opts.Hostname, s.procid)
	if err != nil {
		return err
	}
	// A direct caller also gets a finite budget; the dispatcher may impose a
	// shorter one. The same budget covers resolution, connect, TLS and write.
	ctx, cancel := context.WithTimeout(ctx, syslogWriteTimeout)
	defer cancel()
	if contextErr := ctx.Err(); contextErr != nil {
		return fmt.Errorf("before sending syslog frame: %w", contextErr)
	}
	if connectErr := s.connect(ctx); connectErr != nil {
		return connectErr
	}
	deadline, _ := ctx.Deadline()
	if deadlineErr := s.conn.SetWriteDeadline(deadline); deadlineErr != nil {
		return errors.Join(deadlineErr, s.disconnect())
	}
	// Cancel active socket I/O even when the context ends before its deadline.
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = s.conn.SetWriteDeadline(time.Now())
		close(stopped)
	})
	n, err := io.WriteString(s.conn, frame)
	if !stop() {
		<-stopped
	}
	if err == nil && n != len(frame) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return errors.Join(err, ctx.Err(), s.disconnect())
	}
	return nil
}

func (s *SyslogSink) connect(ctx context.Context) error {
	if s.conn != nil {
		return nil
	}
	dialer := &net.Dialer{KeepAlive: syslogKeepAlive}
	conn, err := dialer.DialContext(ctx, "tcp", s.opts.Address)
	if err != nil {
		return fmt.Errorf("connect syslog transport: %w", err)
	}
	s.conn = conn
	if s.opts.Transport == "tls" {
		secured := tls.Client(conn, s.opts.TLS)
		s.conn = secured
		if err := secured.HandshakeContext(ctx); err != nil {
			return errors.Join(ErrSyslogTLS, err, s.disconnect())
		}
	}
	s.connected.Store(true)
	return nil
}

// Close closes any active connection and prevents future writes from reconnecting.
func (s *SyslogSink) Close() error {
	if s == nil {
		return nil
	}
	s.closed = true
	return s.disconnect()
}
