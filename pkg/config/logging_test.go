package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func TestConfiguredBoundedLoggingOwnerAndSinkBounds(t *testing.T) {
	settings, err := effectiveLogging(&LoggingConfig{EventLog: EventLogConfig{Enabled: new(false)},
		File: FileLogConfig{Enabled: new(true), Path: filepath.Join(t.TempDir(), "private", "adbind.jsonl")}}, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	logger, err := settings.NewLogger(logging.Options{Debug: true, DisableConsole: true,
		Structured: &logging.DispatcherOptions{Generation: 11, Instance: "qualification"}})
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("compatible info")
	logger.Warnf("compatible %s", "warning")
	logger.Debugf("password=%s", "never-write-this")
	if err := logger.Emit(logging.Event{ID: logging.EventListener, Severity: logging.SevError, Component: "listener",
		CorrelationID: "request-1", Endpoint: "127.0.0.1:389", Outcome: "failed", ErrorCode: "bind_failed"}); err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(settings.FilePath)
	if err != nil || strings.Contains(string(data), "never-write-this") {
		t.Fatal("shared redaction/compatible methods failed", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 4 {
		t.Fatal("close did not flush bounded queue", len(lines))
	}
	var event logging.Event
	if err := json.Unmarshal([]byte(lines[3]), &event); err != nil || event.ID != logging.EventListener || event.CorrelationID != "request-1" ||
		event.Instance != "qualification" || event.Generation != 11 {
		t.Fatal("shared event identity lost", event, err)
	}
	health := logger.Health()
	found := false
	for _, sink := range health.Sinks {
		if sink.Name == "file" {
			found = sink.Written == 4 && sink.QueueBytes == 0
		}
	}
	if !found {
		t.Fatal("configured queue wiring/health failed", health)
	}
	for _, change := range []func(*EffectiveLogging){
		func(s *EffectiveLogging) { s.EventLogEnabled = true },
		func(s *EffectiveLogging) { s.SyslogEnabled = true; s.SyslogTransport = "udp" },
		func(s *EffectiveLogging) { s.FileEnabled = false },
		func(s *EffectiveLogging) { s.MaxQueueBytes = 1 },
	} {
		invalid := settings
		change(&invalid)
		if owner, err := invalid.NewLogger(logging.Options{DisableConsole: true}); err == nil {
			owner.Close()
			t.Fatal("unimplemented/misconfigured sink silently accepted", invalid)
		}
	}

}

func TestConfiguredLoggingErrorContext(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		change  func(*EffectiveLogging, *logging.Options, string)
		prefix  string
		missing bool
	}{
		{
			name: "logger-construction",
			change: func(settings *EffectiveLogging, opts *logging.Options, _ string) {
				settings.SyslogEnabled = false
				opts.ShutdownTimeout = -time.Second
			},
			prefix: "create configured logger: logging shutdown timeout",
		},
		{
			name: "syslog-destination",
			change: func(settings *EffectiveLogging, _ *logging.Options, _ string) {
				settings.SyslogAddress = "missing-port"
			},
			prefix: "configure syslog: validate syslog destination: ",
		},
		{
			name: "syslog-trust",
			change: func(settings *EffectiveLogging, _ *logging.Options, path string) {
				settings.SyslogCAFile = path
			},
			prefix:  "configure syslog: configure syslog TLS trust: ",
			missing: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			settings := configuredFileSyslog(t, "tls", "collector.example.test:6514")
			opts := logging.Options{DisableConsole: true}
			path := filepath.Join(t.TempDir(), "missing-ca.pem")
			test.change(&settings, &opts, path)
			if !test.missing {
				path = ""
			}
			checkConfiguredLoggingFailure(t, settings, opts, test.prefix, path)
		})
	}
}

func TestConfiguredSyslogIdentityInputFailures(t *testing.T) {
	t.Parallel()
	const limit = 1 << 20
	for _, test := range []struct {
		name        string
		publicSize  int
		privateSize int
		missing     string
		prefix      string
	}{
		{
			name: "missing-certificate", missing: "public",
			prefix: "configure syslog: read syslog client certificate: ",
		},
		{
			name: "missing-private-key", publicSize: 32, missing: "private",
			prefix: "configure syslog: read syslog client private key: ",
		},
		{
			name: "certificate-over-limit", publicSize: limit + 1,
			prefix: "configure syslog: read syslog client certificate: ",
		},
		{
			name: "private-key-over-limit", publicSize: 32, privateSize: limit + 1,
			prefix: "configure syslog: read syslog client private key: ",
		},
		{
			name: "exact-input-limits-reach-redacted-parser", publicSize: limit, privateSize: limit,
			prefix: "configure syslog: syslog client certificate/key pair is invalid",
		},
		{
			name: "malformed-identity-redacted", publicSize: 32, privateSize: 32,
			prefix: "configure syslog: syslog client certificate/key pair is invalid",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			settings := configuredFileSyslog(t, "tls", "collector.example.test:6514")
			root := t.TempDir()
			settings.SyslogCertFile = filepath.Join(root, "client.pem")
			settings.SyslogKeyFile = filepath.Join(root, "private", "client.key")
			body := func(size int) string {
				const marker = "synthetic-sensitive-"
				return strings.Repeat(marker, size/len(marker)+1)[:size]
			}
			if test.publicSize != 0 {
				if err := os.WriteFile(settings.SyslogCertFile, []byte(body(test.publicSize)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if test.privateSize != 0 {
				file, err := openSyslogTestPrivate(settings.SyslogKeyFile)
				if err != nil {
					t.Fatal(err)
				}
				_, writeErr := file.WriteString(body(test.privateSize))
				if err := errors.Join(writeErr, file.Close()); err != nil {
					t.Fatal(err)
				}
			}
			missingPath := ""
			switch test.missing {
			case "public":
				missingPath = settings.SyslogCertFile
			case "private":
				missingPath = settings.SyslogKeyFile
			}
			checkConfiguredLoggingFailure(t, settings, logging.Options{DisableConsole: true}, test.prefix, missingPath)
		})
	}
}

func checkConfiguredLoggingFailure(t *testing.T, settings EffectiveLogging, opts logging.Options, prefix, missingPath string) {
	t.Helper()
	owner, err := settings.NewLogger(opts)
	if owner != nil {
		if closeErr := owner.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal("invalid configuration retained a logging owner")
	}
	if err == nil || !strings.HasPrefix(err.Error(), prefix) {
		t.Fatalf("wrong logging failure: got %v, want prefix %q", err, prefix)
	}
	if strings.Contains(err.Error(), "synthetic-sensitive") || errors.Unwrap(err) == nil {
		t.Fatalf("logging failure leaked input or lost its cause: %v", err)
	}
	pathError, hasPathError := errors.AsType[*os.PathError](err)
	if missingPath == "" && (hasPathError || errors.Is(err, os.ErrNotExist)) {
		t.Fatalf("logging failure invented a missing-file cause: %v", err)
	}
	if missingPath != "" {
		if !errors.Is(err, os.ErrNotExist) || !hasPathError || pathError == nil {
			t.Fatalf("missing logging input lost its filesystem cause: %v", err)
		}
		if pathError.Path != missingPath || pathError.Op == "" {
			t.Fatalf("wrong logging input provenance: %+v", pathError)
		}
	}
	if _, statErr := os.Stat(settings.FilePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("logging input rejection created a local sink: %v", statErr)
	}
}
