package config

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/logging"
)

type countedSyslogListener struct {
	net.Listener
	closes      atomic.Int32
	accepts     atomic.Int32
	connCloses  atomic.Int32
	deadlineErr error
}

func (listener *countedSyslogListener) Accept() (net.Conn, error) {
	conn, err := listener.Listener.Accept()
	if err != nil {
		return nil, err
	}
	listener.accepts.Add(1)
	return &countedSyslogConn{Conn: conn, closes: &listener.connCloses, deadlineErr: listener.deadlineErr}, nil
}

func (listener *countedSyslogListener) Close() error {
	listener.closes.Add(1)
	return listener.Listener.Close()
}

type countedSyslogConn struct {
	net.Conn
	closes      *atomic.Int32
	deadlineErr error
}

func (conn *countedSyslogConn) Close() error {
	conn.closes.Add(1)
	return conn.Conn.Close()
}

func (conn *countedSyslogConn) SetDeadline(deadline time.Time) error {
	if conn.deadlineErr != nil {
		return conn.deadlineErr
	}
	return conn.Conn.SetDeadline(deadline)
}

func TestSyslogCollectorLifecycle(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"cancel-accept", "cancel-read", "deadline-accept", "receive-failure", "deadline-failure", "receive-success",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			base, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			listener := &countedSyslogListener{Listener: base}
			noConnection := name == "cancel-accept" || name == "deadline-accept"
			wantConnections := int32(1)
			if noConnection {
				wantConnections = 0
			}
			t.Cleanup(func() {
				if listener.closes.Load() != 1 || listener.accepts.Load() != wantConnections ||
					listener.connCloses.Load() != wantConnections {
					t.Errorf("collector resources were not closed exactly once: listener=%d accepts=%d connections=%d",
						listener.closes.Load(), listener.accepts.Load(), listener.connCloses.Load())
				}
			})
			cause := &net.OpError{Op: "read", Net: "tcp", Err: io.ErrUnexpectedEOF}
			if name == "deadline-failure" {
				listener.deadlineErr = cause
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if name == "deadline-accept" {
				expired, expireCancel := context.WithDeadline(ctx, time.Time{})
				defer expireCancel()
				ctx = expired
			}
			entered := make(chan struct{})
			var callbacks atomic.Int32
			var finished atomic.Bool
			wait := serveSyslogTestConnection(
				ctx,
				t,
				listener,
				func(conn net.Conn) error {
					callbacks.Add(1)
					defer finished.Store(true)
					close(entered)
					if name == "receive-failure" {
						return fmt.Errorf("synthetic receive failure: %w", cause)
					}
					if name == "receive-success" {
						return nil
					}
					_, readErr := conn.Read(make([]byte, 1))
					return readErr
				},
			)
			if !noConnection {
				client, dialErr := net.DialTimeout("tcp", base.Addr().String(), time.Second)
				if dialErr != nil {
					t.Fatal(dialErr)
				}
				t.Cleanup(func() {
					if closeErr := client.Close(); closeErr != nil {
						t.Error(closeErr)
					}
				})
			}
			if name == "cancel-read" {
				select {
				case <-entered:
				case <-time.After(3 * time.Second):
					t.Fatal("collector never entered its read")
				}
			}
			canceled := name == "cancel-accept" || name == "cancel-read"
			if canceled {
				cancel()
			}
			result := wait()
			var wantContextErr error
			if canceled {
				wantContextErr = context.Canceled
			}
			if name == "deadline-accept" {
				wantContextErr = context.DeadlineExceeded
			}
			if wantContextErr != nil && !errors.Is(result, wantContextErr) {
				t.Fatalf("collector cancellation lost its cause: %v", result)
			}
			if name == "receive-success" && result != nil {
				t.Fatalf("successful collector failed: %v", result)
			}
			if wantContextErr == nil && name != "receive-success" {
				operation, ok := errors.AsType[*net.OpError](result)
				if !ok || operation != cause || !errors.Is(result, io.ErrUnexpectedEOF) {
					t.Fatalf("collector lost its typed failure: %v", result)
				}
			}
			wantCallbacks := int32(1)
			if noConnection || name == "deadline-failure" {
				wantCallbacks = 0
			}
			if callbacks.Load() != wantCallbacks || finished.Load() != (wantCallbacks == 1) {
				t.Fatal("collector result returned before its callback joined")
			}
			cancel()
			if again := wait(); !errors.Is(again, result) || callbacks.Load() != wantCallbacks {
				t.Fatal("waiting replayed collector work or lost its failure")
			}
		})
	}
}

func TestReadSyslogTestFrame(t *testing.T) {
	t.Parallel()
	maximum := strings.Repeat("x", logging.MaxEventBytes)
	for _, test := range []struct {
		name  string
		input string
		want  string
		cause error
	}{
		{name: "empty", cause: io.EOF},
		{name: "missing-separator", input: "12", cause: io.EOF},
		{name: "non-numeric", input: "bad "},
		{name: "zero", input: "0 "},
		{name: "over-limit", input: strconv.Itoa(logging.MaxEventBytes+1) + " "},
		{name: "truncated-body", input: "3 ab", cause: io.ErrUnexpectedEOF},
		{name: "minimum", input: "1 x", want: "x"},
		{name: "maximum", input: strconv.Itoa(logging.MaxEventBytes) + " " + maximum, want: maximum},
		{name: "binary", input: "3 \x00\xff\x80", want: "\x00\xff\x80"},
		{name: "bounded-prefix", input: strings.Repeat("1", 4097), cause: bufio.ErrBufferFull},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			body, err := readSyslogTestFrame(bufio.NewReader(strings.NewReader(test.input)))
			if test.want != "" {
				if err != nil || string(body) != test.want {
					t.Fatalf("valid frame changed: bytes=%d error=%v", len(body), err)
				}
				return
			}
			if err == nil || body != nil || test.cause != nil && !errors.Is(err, test.cause) {
				t.Fatalf("invalid frame lost its failure or retained a body: %v", err)
			}
			if test.name == "non-numeric" {
				numberError, ok := errors.AsType[*strconv.NumError](err)
				if !ok || numberError == nil || numberError.Num != "bad" {
					t.Fatalf("frame lost its numeric parser provenance: %v", err)
				}
			}
		})
	}
}

func serveSyslogTestConnection(
	parent context.Context,
	t *testing.T,
	listener net.Listener,
	receive func(net.Conn) error,
) func() error {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	done := make(chan struct{})
	accepted := make(chan func() error, 1)
	var resultErr error
	var observed atomic.Bool
	go func() {
		defer close(done)
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			close(accepted)
			resultErr = fmt.Errorf("accept test collector connection: %w", acceptErr)
			return
		}
		closeConn := sync.OnceValue(conn.Close)
		accepted <- closeConn
		close(accepted)
		defer func() { resultErr = errors.Join(resultErr, closeConn()) }()
		deadline, _ := ctx.Deadline()
		if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
			resultErr = fmt.Errorf("set test collector deadline: %w", deadlineErr)
			return
		}
		resultErr = receive(conn)
	}()
	shutdown := sync.OnceValue(func() error {
		listenerErr := listener.Close()
		var connErr error
		if closeConn, ok := <-accepted; ok {
			connErr = closeConn()
		}
		return errors.Join(listenerErr, connErr)
	})
	t.Cleanup(func() {
		cancel()
		closeErr := shutdown()
		<-done
		if closeErr != nil {
			t.Error(closeErr)
		}
		if !observed.Load() && resultErr != nil {
			t.Errorf("unobserved collector failure: %v", resultErr)
		}
	})
	return sync.OnceValue(func() error {
		defer observed.Store(true)
		select {
		case <-done:
			return resultErr
		case <-ctx.Done():
			closeErr := shutdown()
			<-done
			return errors.Join(ctx.Err(), resultErr, closeErr)
		}
	})
}

func readSyslogTestFrame(reader *bufio.Reader) ([]byte, error) {
	prefix, err := reader.ReadSlice(' ')
	if err != nil {
		return nil, fmt.Errorf("read syslog frame length: %w", err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(prefix)))
	if err != nil {
		return nil, fmt.Errorf("parse syslog frame length: %w", err)
	}
	if n < 1 || n > logging.MaxEventBytes {
		return nil, fmt.Errorf("syslog frame length outside supported bounds: %d", n)
	}
	body := make([]byte, n)
	if _, bodyErr := io.ReadFull(reader, body); bodyErr != nil {
		return nil, fmt.Errorf("read syslog frame body: %w", bodyErr)
	}
	return body, nil
}

func waitLogging(t *testing.T, logger *logging.Logger, condition func(logging.LoggingHealth) bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !condition(logger.Health()) {
		if time.Now().After(deadline) {
			t.Fatal("logging health condition not met", logger.Health())
		}
		time.Sleep(time.Millisecond)
	}
}

func configuredFileSyslog(t *testing.T, transport, address string) EffectiveLogging {
	t.Helper()
	settings, err := effectiveLogging(&LoggingConfig{
		EventLog: EventLogConfig{Enabled: new(false)},
		File:     FileLogConfig{Enabled: new(true), Path: filepath.Join(t.TempDir(), "private", "adbind.jsonl")},
		Syslog:   SyslogConfig{Enabled: new(true), Transport: transport, Address: address},
	}, "primary.example.test")
	if err != nil {
		t.Fatal(err)
	}
	return settings
}

func TestSyslogConfiguredDefaultsUsePrimaryDomain(t *testing.T) {
	for _, transport := range []string{"tcp", "tls"} {
		settings := configuredFileSyslog(t, transport, "")
		port := "514"
		if transport == "tls" {
			port = "6514"
		}
		if settings.SyslogAddress != "syslog.primary.example.test:"+port {
			t.Fatal("default used a NetBIOS/user/search domain or wrong port", settings)
		}
	}
	settings := configuredFileSyslog(t, "tcp", "collector.example.test:1514")
	if settings.SyslogAddress != "collector.example.test:1514" {
		t.Fatal("explicit destination lost", settings)
	}
}

func TestConfiguredCollectorFailurePreservesLocalDiagnosticsAndRecovery(t *testing.T) {
	// Reserve an address, then deliberately leave it unbound for the first
	// attempt. No DC, production collector or host policy is involved.
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reservation.Addr().String()
	if closeErr := reservation.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	settings := configuredFileSyslog(t, "tcp", address)
	logger, err := settings.NewLogger(logging.Options{DisableConsole: true, Structured: &logging.DispatcherOptions{
		RetryMin: time.Millisecond, RetryMax: 2 * time.Millisecond, Instance: "collector-qualification", Generation: 12,
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := logger.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	waitLogging(t, logger, func(health logging.LoggingHealth) bool {
		for _, sink := range health.Sinks {
			if sink.Name == "syslog" {
				return sink.Failures > 0 && sink.State == "degraded" && sink.Destination == address && sink.Transport == "tcp" &&
					sink.Plaintext && sink.Connected != nil && !*sink.Connected
			}
		}
		return false
	})
	waitLogging(t, logger, func(health logging.LoggingHealth) bool {
		for _, sink := range health.Sinks {
			if sink.Name == "file" {
				return sink.Written >= 2
			}
		}
		return false
	})
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	wait := serveSyslogTestConnection(
		t.Context(),
		t,
		listener,
		func(conn net.Conn) error {
			reader := bufio.NewReader(conn)
			for i := 0; i < 2; i++ {
				body, frameErr := readSyslogTestFrame(reader)
				if frameErr != nil {
					return frameErr
				}
				at := strings.Index(string(body), "\xef\xbb\xbf")
				if at < 0 {
					return errors.New("collector recovery frame is missing its UTF-8 BOM")
				}
				var event logging.Event
				if decodeErr := json.Unmarshal(body[at+3:], &event); decodeErr != nil {
					return fmt.Errorf("decode collector recovery frame: %w", decodeErr)
				}
				if i == 0 && event.ID != logging.EventLoss || i == 1 && event.Message != "collector restored" {
					return fmt.Errorf("collector recovery frame %d was out of order", i)
				}
			}
			return nil
		},
	)
	logger.Info("collector restored")
	if collectorErr := wait(); collectorErr != nil {
		t.Fatal("collector did not receive loss summary before normal event", collectorErr)
	}
	if closeErr := logger.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	data, err := os.ReadFile(settings.FilePath)
	if err != nil || !strings.Contains(string(data), `"error_code":"plaintext_syslog"`) ||
		!strings.Contains(string(data), `"endpoint":"syslog"`) || !strings.Contains(string(data), `"error_code":"write_failed"`) {
		t.Fatal("collector failure/warning missing from surviving local file", string(data), err)
	}
}

func TestConfiguredSyslogHostCAAndClientCertificate(t *testing.T) {
	authority := testcert.NewAuthority(t, nil)
	serverCertificate := authority.Server(t, "localhost", nil)
	root := t.TempDir()
	ca := filepath.Join(root, "root.pem")
	if err := os.WriteFile(ca, authority.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(42), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, authority.Certificate, &key.PublicKey, authority.Key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certificatePath, keyPath := filepath.Join(root, "client.pem"), filepath.Join(root, "private", "client-key.pem")
	if writeErr := os.WriteFile(certificatePath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	keyFile, err := openSyslogTestPrivate(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	_, keyWriteErr := keyFile.Write(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if keyIOErr := errors.Join(keyWriteErr, keyFile.Close()); keyIOErr != nil {
		t.Fatal(keyIOErr)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(authority.Certificate)
	wait := serveSyslogTestConnection(
		t.Context(),
		t,
		listener,
		func(conn net.Conn) error {
			secured := tls.Server(conn, &tls.Config{
				MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverCertificate},
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
			})
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if handshakeErr := secured.HandshakeContext(ctx); handshakeErr != nil {
				return fmt.Errorf("handshake test collector: %w", handshakeErr)
			}
			_, frameErr := readSyslogTestFrame(bufio.NewReader(secured))
			return frameErr
		},
	)
	_, port, addressErr := net.SplitHostPort(listener.Addr().String())
	if addressErr != nil {
		t.Fatal(addressErr)
	}
	settings := configuredFileSyslog(t, "tls", net.JoinHostPort("localhost", port))
	settings.SyslogCAFile, settings.SyslogCertFile, settings.SyslogKeyFile = ca, certificatePath, keyPath
	options, err := settings.syslogOptions()
	if err != nil {
		t.Fatal("host/additional CA or client key loading failed", err)
	}
	sink, err := logging.NewSyslogSink(*options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := sink.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	record, err := logging.EncodeEvent(logging.Event{ID: logging.EventLegacy, Severity: logging.SevInfo, Message: "mTLS-qualified"})
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := sink.Write(t.Context(), record); writeErr != nil {
		t.Fatal("verified collector rejected", writeErr)
	}
	if collectorErr := wait(); collectorErr != nil {
		t.Fatal("client certificate was not verified", collectorErr)
	}
}
