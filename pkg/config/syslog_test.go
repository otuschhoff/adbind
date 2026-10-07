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
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/logging"
)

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
	settings, err := effectiveLogging(&LoggingConfig{EventLog: EventLogConfig{Enabled: new(false)},
		File:   FileLogConfig{Enabled: new(true), Path: filepath.Join(t.TempDir(), "private", "adbind.jsonl")},
		Syslog: SyslogConfig{Enabled: new(true), Transport: transport, Address: address}}, "primary.example.test")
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
	reservation.Close()
	settings := configuredFileSyslog(t, "tcp", address)
	logger, err := settings.NewLogger(logging.Options{DisableConsole: true, Structured: &logging.DispatcherOptions{
		RetryMin: time.Millisecond, RetryMax: 2 * time.Millisecond, Instance: "collector-qualification", Generation: 12}})
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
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
	defer listener.Close()
	result := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		reader := bufio.NewReader(conn)
		for i := 0; i < 2; i++ {
			prefix, err := reader.ReadString(' ')
			if err != nil {
				result <- err
				return
			}
			n, err := strconv.Atoi(strings.TrimSpace(prefix))
			if err != nil || n < 1 || n > logging.MaxEventBytes {
				result <- io.ErrUnexpectedEOF
				return
			}
			body := make([]byte, n)
			if _, err := io.ReadFull(reader, body); err != nil {
				result <- err
				return
			}
			at := strings.Index(string(body), "\xef\xbb\xbf")
			if at < 0 {
				result <- io.ErrUnexpectedEOF
				return
			}
			var event logging.Event
			if err := json.Unmarshal(body[at+3:], &event); err != nil || i == 0 && event.ID != logging.EventLoss ||
				i == 1 && event.Message != "collector restored" {
				result <- io.ErrUnexpectedEOF
				return
			}
		}
		result <- nil
	}()
	logger.Info("collector restored")
	if err := <-result; err != nil {
		t.Fatal("collector did not receive loss summary before normal event", err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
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
	if err := os.WriteFile(ca, authority.PEM(), 0600); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(42), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, authority.Certificate, &key.PublicKey, authority.Key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certificatePath, keyPath := filepath.Join(root, "client.pem"), filepath.Join(root, "private", "client-key.pem")
	if err := os.WriteFile(certificatePath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	keyFile, err := openSyslogTestPrivate(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keyFile.Write(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
		t.Fatal(err)
	}
	if err := keyFile.Close(); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	pool := x509.NewCertPool()
	pool.AddCert(authority.Certificate)
	result := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer conn.Close()
		secured := tls.Server(conn, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverCertificate},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := secured.HandshakeContext(ctx); err != nil {
			result <- err
			return
		}
		if err := secured.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			result <- err
			return
		}
		reader := bufio.NewReader(secured)
		prefix, err := reader.ReadString(' ')
		if err != nil {
			result <- err
			return
		}
		n, err := strconv.Atoi(strings.TrimSpace(prefix))
		if err != nil || n < 1 || n > logging.MaxEventBytes {
			result <- io.ErrUnexpectedEOF
			return
		}
		_, err = io.CopyN(io.Discard, reader, int64(n))
		result <- err
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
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
	defer sink.Close()
	record, err := logging.EncodeEvent(logging.Event{ID: logging.EventLegacy, Severity: logging.SevInfo, Message: "mTLS-qualified"})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Write(context.Background(), record); err != nil {
		t.Fatal("verified collector rejected", err)
	}
	if err := <-result; err != nil {
		t.Fatal("client certificate was not verified", err)
	}
}
