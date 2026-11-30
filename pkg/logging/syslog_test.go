package logging

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/testcert"
)

func readSyslogFrame(reader *bufio.Reader) (string, error) {
	prefix, err := reader.ReadString(' ')
	if err != nil {
		return "", err
	}
	size, err := strconv.Atoi(strings.TrimSuffix(prefix, " "))
	if err != nil || size < 1 || size > MaxEventBytes {
		return "", errors.New("invalid RFC6587 octet count")
	}
	data := make([]byte, size)
	_, err = io.ReadFull(reader, data)
	return string(data), err
}

func closeLoggingFixture(t *testing.T, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil {
		t.Errorf("close logging fixture: %v", err)
	}
}

func TestSyslogRFC5424OctetFramingAndLimit(t *testing.T) {
	for _, message := range []string{"one\nembedded newline \u96ea", strings.Repeat("a", 100000), strings.Repeat("\x00", 100000)} {
		record, err := EncodeEvent(Event{
			ID: EventListener, Severity: SevWarn, Instance: "instance", Generation: 12,
			Timestamp: time.Date(2026, 10, 7, 12, 0, 0, 123456789, time.UTC), Message: message,
		})
		if err != nil {
			t.Fatal(err)
		}
		frame, err := FormatSyslog(record, "host.example.test", "42")
		if err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(strings.NewReader(frame + frame))
		for i := 0; i < 2; i++ {
			actual, err := readSyslogFrame(reader)
			header := "<28>1 2026-10-07T12:00:00.123456Z host.example.test adbind 42 event-1001 - \xef\xbb\xbf"
			if err != nil || !strings.HasPrefix(actual, header) || len(actual) > MaxEventBytes {
				t.Fatal("RFC5424/6587 frame or byte cap", len(actual), err)
			}
			var event Event
			if err := json.Unmarshal([]byte(strings.TrimPrefix(actual, header)), &event); err != nil ||
				event.ID != EventListener || event.Generation != 12 || event.Instance != "instance" ||
				event.Timestamp.Nanosecond() != 123456789 {
				t.Fatal("shared event metadata lost", event, err)
			}
			if len(message) > MaxEventBytes && (!event.Truncated || event.OriginalBytes != len(message)) {
				t.Fatal("transport truncation metadata lost", event)
			}
		}
	}
}

func TestSyslogTCPConnectionReuseAndReconnect(t *testing.T) {
	listener, listenErr := net.Listen("tcp", "127.0.0.1:0")
	if listenErr != nil {
		t.Fatal(listenErr)
	}
	defer closeLoggingFixture(t, listener)
	result := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			result <- acceptErr
			return
		}
		readErr := func() error {
			reader := bufio.NewReader(connection)
			for i := 0; i < 2; i++ {
				if _, frameErr := readSyslogFrame(reader); frameErr != nil {
					return frameErr
				}
			}
			return nil
		}()
		result <- errors.Join(readErr, connection.Close())
	}()
	sink, sinkErr := NewSyslogSink(SyslogOptions{Address: listener.Addr().String(), Transport: "tcp"})
	if sinkErr != nil {
		t.Fatal(sinkErr)
	}
	defer closeLoggingFixture(t, sink)
	record := fileRecord(t, 100)
	for i := 0; i < 2; i++ {
		if writeErr := sink.Write(context.Background(), record); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	if resultErr := <-result; resultErr != nil || !sink.Connected() {
		t.Fatal("TCP connection/framing", resultErr)
	}
	// A failed local socket write must retire, not keep, a poisoned connection.
	if closeErr := sink.conn.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if writeErr := sink.Write(context.Background(), record); writeErr == nil || sink.Connected() || sink.conn != nil {
		t.Fatal("failed connection retained", writeErr)
	}
	result = make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			result <- acceptErr
			return
		}
		_, frameErr := readSyslogFrame(bufio.NewReader(conn))
		result <- errors.Join(frameErr, conn.Close())
	}()
	if writeErr := sink.Write(context.Background(), record); writeErr != nil {
		t.Fatal("reconnect failed", writeErr)
	}
	if resultErr := <-result; resultErr != nil {
		t.Fatal(resultErr)
	}
}

func TestSyslogVerifiedTLSAndNoDowngrade(t *testing.T) {
	authority := testcert.NewAuthority(t, nil)
	pool := x509.NewCertPool()
	pool.AddCert(authority.Certificate)
	for _, fixture := range []struct {
		name string
		host string
		pool *x509.CertPool
		pass bool
	}{
		{"verified", "localhost", pool, true},
		{"wrong identity", "wrong.example.test", pool, false},
		{"untrusted", "localhost", x509.NewCertPool(), false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			certificate := authority.Server(t, fixture.host, nil)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer closeLoggingFixture(t, listener)
			result := make(chan error, 1)
			go func() {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					result <- acceptErr
					return
				}
				tlsConn := tls.Server(conn, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}})
				peerErr := tlsConn.Handshake()
				if peerErr == nil {
					_, peerErr = readSyslogFrame(bufio.NewReader(tlsConn))
				}
				result <- errors.Join(peerErr, conn.Close())
			}()
			_, port, err := net.SplitHostPort(listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			sink, err := NewSyslogSink(SyslogOptions{
				Address: net.JoinHostPort("localhost", port), Transport: "tls",
				TLS: &tls.Config{RootCAs: fixture.pool, MinVersion: tls.VersionTLS12},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer closeLoggingFixture(t, sink)
			err = sink.Write(context.Background(), fileRecord(t, 100))
			if fixture.pass {
				if err != nil || !sink.Connected() {
					t.Fatal("verified TLS rejected", err)
				}
				if resultErr := <-result; resultErr != nil {
					t.Fatal(resultErr)
				}
				return
			}
			if !errors.Is(err, ErrSyslogTLS) || sink.Connected() || sink.conn != nil {
				t.Fatal("TLS failure downgraded or retained", err)
			}
			if peerErr := <-result; peerErr == nil {
				t.Fatal("collector did not observe failed TLS handshake")
			}
		})
	}
}

func TestSyslogStalledHandshakeHonorsContext(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closeLoggingFixture(t, listener)
	done := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		_, readErr := io.Copy(io.Discard, conn)
		done <- errors.Join(readErr, conn.Close())
	}()
	sink, err := NewSyslogSink(SyslogOptions{Address: listener.Addr().String(), Transport: "tls"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeLoggingFixture(t, sink)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = sink.Write(ctx, fileRecord(t, 20))
	if err == nil || time.Since(start) > time.Second || sink.Connected() {
		t.Fatal("stalled collector ignored context", err)
	}
	if peerErr := <-done; peerErr != nil {
		t.Fatal("stalled collector fixture failed", peerErr)
	}
}

func TestSyslogInvalidOptionsFailClosed(t *testing.T) {
	userinfo := url.URL{Scheme: "ldap", User: url.UserPassword("fixture", rand.Text()), Host: "example.test:514"}
	for _, options := range []SyslogOptions{
		{Address: ".:514"},
		{Address: "bad..example:514"},
		{Address: "-bad.example:514"},
		{Address: "bad-.example:514"},
		{Address: strings.Repeat("a", 64) + ".example:514"},
		{Address: "example.test:514", Transport: "udp"},
		{Address: "0.0.0.0:514"},
		{Address: "224.0.0.1:514"},
		{Address: "255.255.255.255:514"},
		{Address: "example.test:0"},
		{Address: userinfo.String()},
		{Address: "example.test:514", TLS: &tls.Config{}},
		{
			Address:   "example.test:6514",
			Transport: "tls",
			TLS:       &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- verify the constructor rejects this option
		},
		{Address: "example.test:6514", Transport: "tls", TLS: &tls.Config{ServerName: "other.test"}},
	} {
		if _, err := NewSyslogSink(options); err == nil {
			t.Fatal("unsafe syslog options accepted")
		}
	}
}

func TestSyslogTLSVersionPolicy(t *testing.T) {
	for _, version := range []struct {
		name    string
		version uint16
		allowed bool
	}{
		{name: "default", allowed: true},
		{name: "TLS10", version: tls.VersionTLS10},
		{name: "TLS11", version: tls.VersionTLS11},
		{name: "TLS12", version: tls.VersionTLS12, allowed: true},
		{name: "TLS13", version: tls.VersionTLS13, allowed: true},
	} {
		t.Run(version.name, func(t *testing.T) {
			for _, bound := range []string{"min", "max"} {
				t.Run(bound, func(t *testing.T) {
					cfg := &tls.Config{}
					if bound == "min" {
						cfg.MinVersion = version.version
					} else {
						cfg.MaxVersion = version.version
					}
					sink, err := NewSyslogSink(SyslogOptions{
						Address: "example.test:6514", Hostname: "sender.example.test",
						Transport: "tls", TLS: cfg,
					})
					if (err == nil) != version.allowed {
						t.Fatalf("acceptance = %v, want %v (err: %v)", err == nil, version.allowed, err)
					}
					if version.allowed && sink.opts.TLS.MinVersion != max(cfg.MinVersion, tls.VersionTLS12) {
						t.Fatalf("unexpected TLS minimum: %x", sink.opts.TLS.MinVersion)
					}
				})
			}
		})
	}
}

func TestSyslogBlockedWriteDeadlineAndEarlyCancellation(t *testing.T) {
	for _, early := range []bool{false, true} {
		t.Run(strconv.FormatBool(early), func(t *testing.T) {
			sink, err := NewSyslogSink(SyslogOptions{Address: "localhost:514"})
			if err != nil {
				t.Fatal(err)
			}
			writer, reader := net.Pipe()
			defer closeLoggingFixture(t, reader)
			defer closeLoggingFixture(t, sink)
			sink.conn = writer
			sink.connected.Store(true)
			var ctx context.Context
			var cancel context.CancelFunc
			if early {
				ctx, cancel = context.WithCancel(context.Background())
				timer := time.AfterFunc(20*time.Millisecond, cancel)
				defer timer.Stop()
			} else {
				ctx, cancel = context.WithTimeout(context.Background(), 40*time.Millisecond)
			}
			defer cancel()
			start := time.Now()
			err = sink.Write(ctx, fileRecord(t, 100))
			if err == nil || time.Since(start) > time.Second || sink.Connected() || sink.conn != nil {
				t.Fatal("blocked socket was not bounded and retired", err)
			}
			expected := "write_timeout"
			if early {
				expected = "write_cancelled"
			}
			if code := sinkErrorCode(err); code != expected {
				t.Fatal("socket failure lost deadline/cancellation cause", code, err)
			}
		})
	}
}

type shortSyslogConn struct{ net.Conn }

func (shortSyslogConn) Write(data []byte) (int, error) { return len(data) - 1, nil }

func TestSyslogShortWriteRetiresConnection(t *testing.T) {
	sink, err := NewSyslogSink(SyslogOptions{Address: "localhost:514"})
	if err != nil {
		t.Fatal(err)
	}
	writer, reader := net.Pipe()
	defer closeLoggingFixture(t, reader)
	defer closeLoggingFixture(t, sink)
	sink.conn = shortSyslogConn{writer}
	sink.connected.Store(true)
	if err := sink.Write(context.Background(), fileRecord(t, 100)); !errors.Is(err, io.ErrShortWrite) ||
		sink.conn != nil || sink.Connected() {
		t.Fatal("short write reported success or retained stream", err)
	}
}

func TestSyslogDefaultWriteBudget(t *testing.T) {
	sink, err := NewSyslogSink(SyslogOptions{Address: "localhost:514"})
	if err != nil {
		t.Fatal(err)
	}
	writer, reader := net.Pipe()
	defer closeLoggingFixture(t, reader)
	defer closeLoggingFixture(t, sink)
	sink.conn = writer
	sink.connected.Store(true)
	start := time.Now()
	err = sink.Write(context.Background(), fileRecord(t, 100))
	elapsed := time.Since(start)
	if sinkErrorCode(err) != "write_timeout" || elapsed < 1900*time.Millisecond || elapsed > 4*time.Second ||
		sink.conn != nil || sink.Connected() {
		t.Fatal("default two-second write budget not enforced", elapsed, err)
	}
}
