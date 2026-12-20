package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pki"
)

func TestParseConfig_DefaultsAndValidation(t *testing.T) {
	t.Parallel()

	raw := []byte(`
ca:
  host: corp1-pki-vs.corp.example.com
  name: SUBCA-CORP-01
ad:
  domain: corp.example.com
  keytab: /etc/adpki-validator/validator.keytab
policy:
  templates:
    - CORP-Linux-SPN-TLS
  allowed_domains:
    - corp.example.com
  verify_dns: true
`)
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	if cfg.CA.Level != "privacy" || cfg.CA.Auth != "krb5" {
		t.Errorf("unexpected CA defaults: auth=%q level=%q", cfg.CA.Auth, cfg.CA.Level)
	}
	if cfg.Poll.Interval != defaultPollInterval || cfg.Poll.BatchLimit != pki.DefaultValidatorBatchLimit {
		t.Errorf("unexpected poll defaults: %+v", cfg.Poll)
	}
	if !cfg.DenyInvalidEnabled() {
		t.Error("expected deny_invalid to default to true")
	}

	// Reject ca.level=connect
	badConnect := []byte(`
ca:
  level: connect
policy:
  templates: [CORP-Linux-SPN-TLS]
  allowed_domains: [corp.example.com]
`)
	if _, err := ParseConfig(badConnect); err == nil {
		t.Error("expected ParseConfig to reject ca.level=connect")
	}

	// Reject missing templates
	noTemplates := []byte(`
policy:
  allowed_domains: [corp.example.com]
`)
	if _, err := ParseConfig(noTemplates); err == nil {
		t.Error("expected ParseConfig to reject empty policy.templates")
	}
}

func TestMatchTemplateCNAndOID(t *testing.T) {
	t.Parallel()

	byName := map[string]pki.ADTemplateInfo{
		"corp-linux-spn-tls": {CN: "CORP-Linux-SPN-TLS", OID: "1.3.6.1.4.1.311.21.8.42"},
	}
	byOID := map[string]pki.ADTemplateInfo{
		"1.3.6.1.4.1.311.21.8.42": {CN: "CORP-Linux-SPN-TLS", OID: "1.3.6.1.4.1.311.21.8.42"},
	}

	got := matchTemplateCNAndOID([]string{"CORP-Linux-SPN-TLS"}, byName, byOID)
	want := []string{"CORP-Linux-SPN-TLS", "1.3.6.1.4.1.311.21.8.42"}
	if !slices.Equal(got, want) {
		t.Fatalf("matchTemplateCNAndOID = %v, want %v", got, want)
	}
}

type mockValidatorSession struct {
	process func(ctx context.Context) (pki.ValidationStats, error)
	closed  atomic.Int32
}

func (m *mockValidatorSession) ProcessOnce(ctx context.Context) (pki.ValidationStats, error) {
	return m.process(ctx)
}

func (m *mockValidatorSession) Close(_ context.Context) {
	m.closed.Add(1)
}

func TestDaemon_RunReconnectsAndStopsCleanly(t *testing.T) {
	t.Parallel()

	cfg := Config{
		Policy: PolicyConfig{
			Templates:      []string{"CORP-Linux-SPN-TLS"},
			AllowedDomains: []string{"corp.example.com"},
		},
		Poll: PollConfig{
			Interval:     5 * time.Millisecond,
			ErrorBackoff: 5 * time.Millisecond,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var opens atomic.Int32
	var calls atomic.Int32
	var lastSess *mockValidatorSession

	daemon := newDaemonWithOpener(cfg, nil, func(_ context.Context) (validatorSession, error) {
		n := opens.Add(1)
		s := &mockValidatorSession{
			process: func(_ context.Context) (pki.ValidationStats, error) {
				c := calls.Add(1)
				if n == 1 && c == 1 {
					return pki.ValidationStats{}, errors.New("simulated RPC reset")
				}
				if c >= 2 {
					cancel()
				}
				return pki.ValidationStats{Scanned: 1, Approved: 1}, nil
			},
		}
		lastSess = s
		return s, nil
	})

	if err := daemon.Run(ctx); err != nil {
		t.Fatalf("Daemon.Run returned error: %v", err)
	}
	if opens.Load() < 2 {
		t.Errorf("expected reconnect (>=2 opens), got %d", opens.Load())
	}
	if lastSess == nil || lastSess.closed.Load() != 1 {
		t.Error("expected final session to be closed on shutdown")
	}
}

func TestDaemon_RunRecoversFromSessionPanic(t *testing.T) {
	t.Parallel()

	cfg := Config{
		Policy: PolicyConfig{
			Templates:      []string{"CORP-Linux-SPN-TLS"},
			AllowedDomains: []string{"corp.example.com"},
		},
		Poll: PollConfig{
			Interval:     5 * time.Millisecond,
			ErrorBackoff: 5 * time.Millisecond,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var opens atomic.Int32
	daemon := newDaemonWithOpener(cfg, nil, func(_ context.Context) (validatorSession, error) {
		n := opens.Add(1)
		return &mockValidatorSession{
			process: func(_ context.Context) (pki.ValidationStats, error) {
				if n == 1 {
					panic("synthetic CSRA codec panic")
				}
				cancel()
				return pki.ValidationStats{Scanned: 1}, nil
			},
		}, nil
	})

	if err := daemon.Run(ctx); err != nil {
		t.Fatalf("Daemon.Run failed after panic: %v", err)
	}
	if opens.Load() < 2 {
		t.Fatalf("expected daemon to recover and reconnect after panic, opens=%d", opens.Load())
	}
}

func TestLoggingConfigValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		cfg     LoggingConfig
		wantErr bool
	}{
		{name: "defaults", cfg: LoggingConfig{}},
		{name: "valid tls syslog", cfg: LoggingConfig{
			Level: "debug", Format: "json", Journal: "false",
			EventLog: EventLogConfig{Enabled: "auto", Source: "adpki-validator"},
			Syslog:   SyslogLoggingConfig{Enabled: true, Address: "syslog.example.com:6514", Transport: "tls"},
		}},
		{name: "bad level", cfg: LoggingConfig{Level: "verbose"}, wantErr: true},
		{name: "bad format", cfg: LoggingConfig{Format: "xml"}, wantErr: true},
		{name: "bad journal", cfg: LoggingConfig{Journal: "maybe"}, wantErr: true},
		{name: "bad eventlog", cfg: LoggingConfig{EventLog: EventLogConfig{Enabled: "sometimes"}}, wantErr: true},
		{name: "syslog missing address", cfg: LoggingConfig{Syslog: SyslogLoggingConfig{Enabled: true}}, wantErr: true},
		{name: "syslog bad transport", cfg: LoggingConfig{Syslog: SyslogLoggingConfig{Enabled: true, Address: "127.0.0.1:514", Transport: "udp"}}, wantErr: true},
		{name: "syslog tcp with ca_file", cfg: LoggingConfig{Syslog: SyslogLoggingConfig{Enabled: true, Address: "127.0.0.1:514", Transport: "tcp", CAFile: "/tmp/ca.pem"}}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.cfg.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() err = %v, wantErr = %t", err, tc.wantErr)
			}
		})
	}
}

func TestNewValidatorLogger_ConsoleAndSyslog(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer func() { _ = ln.Close() }()

	received := make(chan string, 2)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		scanner := bufio.NewScanner(conn)
		if scanner.Scan() {
			received <- scanner.Text()
		}
	}()

	var stderr bytes.Buffer
	logger, closeFn, err := newValidatorLogger(LoggingConfig{
		Level:   "info",
		Format:  "json",
		Journal: "false",
		EventLog: EventLogConfig{
			Enabled: "false",
		},
		Syslog: SyslogLoggingConfig{
			Enabled:   true,
			Address:   ln.Addr().String(),
			Transport: "tcp",
			Hostname:  "validator.example.test",
		},
	}, &stderr, false)
	if err != nil {
		t.Fatalf("newValidatorLogger failed: %v", err)
	}

	logger.Info("approved certificate request", "request_id", 42, "template", "CORP-Linux-SPN-TLS")
	if closeErr := closeFn(); closeErr != nil {
		t.Fatalf("closeLogger failed: %v", closeErr)
	}

	if !strings.Contains(stderr.String(), `"msg":"approved certificate request"`) || !strings.Contains(stderr.String(), `"request_id":42`) {
		t.Fatalf("unexpected console JSON output: %q", stderr.String())
	}

	select {
	case frame := <-received:
		if !strings.Contains(frame, "approved certificate request") || !strings.Contains(frame, "request_id=42") {
			t.Fatalf("unexpected syslog frame: %q", frame)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RFC 5424 syslog frame")
	}
}
