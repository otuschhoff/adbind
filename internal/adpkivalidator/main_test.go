package adpkivalidator

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"log/slog"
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

func TestResolveAllowedDomains(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		configured []string
		joined     string
		want       []string
		wantErr    bool
	}{
		{
			name:   "omitted defaults to joined domain",
			joined: "Corp.Example.com.",
			want:   []string{"corp.example.com"},
		},
		{
			name:       "placeholder expands and merges with extra domain",
			configured: []string{"<joinedDomain>", "sub.example.com", "corp.example.com"},
			joined:     "corp.example.com",
			want:       []string{"corp.example.com", "sub.example.com"},
		},
		{
			name:       "auto token expands to joined domain",
			configured: []string{"auto"},
			joined:     "ad.example.test",
			want:       []string{"ad.example.test"},
		},
		{
			name:    "omitted without joined domain fails",
			wantErr: true,
		},
		{
			name:       "placeholder without joined domain fails",
			configured: []string{"<joinedDomain>"},
			wantErr:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := resolveAllowedDomains(tc.configured, tc.joined)
			if (err != nil) != tc.wantErr {
				t.Fatalf("resolveAllowedDomains() err=%v, wantErr=%t", err, tc.wantErr)
			}
			if !tc.wantErr && !slices.Equal(got, tc.want) {
				t.Fatalf("resolveAllowedDomains() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestResolveCredentialPlans(t *testing.T) {
	t.Parallel()

	noEnv := func(string) string { return "" }
	noneReadable := func(string) bool { return false }

	t.Run("windows auto prefers SSPI first", func(t *testing.T) {
		t.Parallel()
		plans, err := resolveCredentialPlans(ADConfig{}, "windows", noEnv, noneReadable)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(plans) != 1 || plans[0].source != credSourceSSPI {
			t.Fatalf("plans = %+v, want [sspi]", plans)
		}
	})

	t.Run("windows auto adds KRB5CCNAME fallback after SSPI", func(t *testing.T) {
		t.Parallel()
		plans, err := resolveCredentialPlans(
			ADConfig{},
			"windows",
			func(k string) string {
				if k == "KRB5CCNAME" {
					return "FILE:C:\\temp\\krb5cc"
				}
				return ""
			},
			func(p string) bool { return p == "C:\\temp\\krb5cc" },
		)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(plans) != 2 || plans[0].source != credSourceSSPI || plans[1].source != credSourceCCache {
			t.Fatalf("plans = %+v, want [sspi, ccache]", plans)
		}
	})

	t.Run("windows explicit keytab overrides SSPI", func(t *testing.T) {
		t.Parallel()
		plans, err := resolveCredentialPlans(ADConfig{Keytab: "C:\\validator.keytab"}, "windows", noEnv, noneReadable)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(plans) != 1 || plans[0].source != credSourceKeytab || plans[0].keytabPath != "C:\\validator.keytab" {
			t.Fatalf("plans = %+v, want [keytab]", plans)
		}
	})

	t.Run("linux rejects explicit sspi", func(t *testing.T) {
		t.Parallel()
		if _, err := resolveCredentialPlans(ADConfig{Source: "sspi"}, "linux", noEnv, noneReadable); err == nil {
			t.Fatal("expected sspi on linux to fail")
		}
	})

	t.Run("linux auto discovers readable default keytab", func(t *testing.T) {
		t.Parallel()
		plans, err := resolveCredentialPlans(
			ADConfig{},
			"linux",
			noEnv,
			func(p string) bool { return p == "/etc/adpki-validator/validator.keytab" },
		)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(plans) != 1 || plans[0].source != credSourceKeytab || plans[0].keytabPath != "/etc/adpki-validator/validator.keytab" {
			t.Fatalf("plans = %+v, want [/etc/adpki-validator/validator.keytab]", plans)
		}
	})

	t.Run("minimal config without allowed_domains parses cleanly", func(t *testing.T) {
		t.Parallel()
		cfg, err := ParseConfig([]byte("policy:\n  templates: [CORP-Linux-SPN-TLS]\n"))
		if err != nil {
			t.Fatalf("ParseConfig(minimal) failed: %v", err)
		}
		if cfg.AD.Source != credSourceAuto || len(cfg.Policy.AllowedDomains) != 0 {
			t.Fatalf("unexpected minimal config: %+v", cfg)
		}
	})

	t.Run("cli-only flags without config file", func(t *testing.T) {
		t.Parallel()
		cfg, err := loadAndApplyFlags(rootFlags{
			templates:  []string{"CORP-Linux-SPN-TLS"},
			credSource: "sspi",
			dryRun:     true,
		})
		if err != nil {
			t.Fatalf("loadAndApplyFlags failed: %v", err)
		}
		if cfg.AD.Source != credSourceSSPI || !cfg.Policy.DryRun || len(cfg.Policy.Templates) != 1 {
			t.Fatalf("unexpected CLI config: %+v", cfg)
		}
	})
}

func TestDaemon_EventWatchWakeAndFallbackInterval(t *testing.T) {
	t.Parallel()

	cfg := Config{
		Policy: PolicyConfig{
			Templates: []string{"CORP-Linux-SPN-TLS"},
		},
		Poll: PollConfig{
			Interval:         2 * time.Second,
			FallbackInterval: 10 * time.Minute,
			ErrorBackoff:     50 * time.Millisecond,
			EventWatch: EventWatchConfig{
				Enabled: "auto",
				Channel: "Security",
				EventID: 4886,
			},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	firstDone := make(chan struct{})
	secondDone := make(chan struct{})
	var calls atomic.Int32
	var triggerWake func()

	daemon := newDaemonWithOpener(cfg, nil, func(_ context.Context) (validatorSession, error) {
		return &mockValidatorSession{
			process: func(_ context.Context) (pki.ValidationStats, error) {
				switch calls.Add(1) {
				case 1:
					close(firstDone)
				case 2:
					close(secondDone)
					cancel()
				}
				return pki.ValidationStats{Scanned: 1}, nil
			},
		}, nil
	})
	daemon.startWatch = func(_ context.Context, _ EventWatchConfig, _ *slog.Logger, wake func()) (bool, func(), error) {
		triggerWake = wake
		return true, func() {}, nil
	}

	runErr := make(chan error, 1)
	go func() {
		runErr <- daemon.Run(ctx)
	}()

	select {
	case <-firstDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial cycle")
	}

	// Trigger immediate wake while idle on the 10-minute fallback interval.
	started := time.Now()
	triggerWake()

	select {
	case <-secondDone:
	case <-time.After(2 * time.Second):
		t.Fatal("event wake did not trigger immediate validation cycle")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("wake took too long: %s", elapsed)
	}
	if err := <-runErr; err != nil {
		t.Fatalf("Daemon.Run returned error: %v", err)
	}
}

func TestEventWatchConfigValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		cfg     EventWatchConfig
		wantErr bool
	}{
		{name: "valid default", cfg: EventWatchConfig{Enabled: "auto", Channel: "Security", EventID: 4886}},
		{name: "bad enabled", cfg: EventWatchConfig{Enabled: "maybe", Channel: "Security", EventID: 4886}, wantErr: true},
		{name: "unsafe channel", cfg: EventWatchConfig{Enabled: "auto", Channel: "Sec<urity>", EventID: 4886}, wantErr: true},
		{name: "zero event id", cfg: EventWatchConfig{Enabled: "auto", Channel: "Security", EventID: 0}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.cfg.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() err=%v, wantErr=%t", err, tc.wantErr)
			}
		})
	}
}

func TestFormatRecordText_EscapesLogInjection(t *testing.T) {
	t.Parallel()

	rec := slog.NewRecord(time.Now(), slog.LevelWarn, "rejected CSR", 0)
	rec.AddAttrs(
		slog.String("cn", "evil.example.com\napproved request_id=99"),
		slog.String("reason", "bad SAN=foo bar"),
		slog.String("simple", "ok"),
	)
	got := formatRecordText(rec, "pki.", nil)
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("formatRecordText leaked raw newline: %q", got)
	}
	if !strings.Contains(got, `pki.cn="evil.example.com\napproved request_id=99"`) {
		t.Fatalf("expected quoted CN in %q", got)
	}
	if !strings.Contains(got, `pki.reason="bad SAN=foo bar"`) {
		t.Fatalf("expected quoted reason in %q", got)
	}
	if !strings.Contains(got, `pki.simple=ok`) {
		t.Fatalf("expected unquoted simple attr in %q", got)
	}
}

func TestDaemon_LastProgressFreshWhileIdleWaiting(t *testing.T) {
	t.Parallel()

	d := newDaemonWithOpener(Config{}, nil, nil)
	d.lastProgress.Store(time.Now().Add(-10 * time.Minute).UnixNano())
	if time.Since(d.LastProgress()) < 5*time.Minute {
		t.Fatal("expected stale LastProgress while not waiting")
	}
	d.waiting.Store(true)
	if time.Since(d.LastProgress()) > time.Second {
		t.Fatal("expected fresh LastProgress while cleanly idle-waiting")
	}
}
