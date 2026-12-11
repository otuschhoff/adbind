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
	settings, err := effectiveLogging(&LoggingConfig{
		EventLog: EventLogConfig{Enabled: new(false)},
		File:     FileLogConfig{Enabled: new(true), Path: filepath.Join(t.TempDir(), "private", "adbind.jsonl")},
	}, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	logger, err := settings.NewLogger(nil, logging.Options{
		Debug: true, DisableConsole: true,
		ShutdownTimeout: 10 * time.Second,
		Structured: &logging.DispatcherOptions{
			Generation:   11,
			Instance:     "qualification",
			WriteTimeout: 10 * time.Second,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := logger.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	logger.Info("compatible info")
	logger.Warnf("compatible %s", "warning")
	logger.Debugf("password=%s", "never-write-this")
	if emitErr := logger.Emit(logging.Event{
		ID: logging.EventListener, Severity: logging.SevError, Component: "listener",
		CorrelationID: "request-1", Endpoint: "127.0.0.1:389", Outcome: "failed", ErrorCode: "bind_failed",
	}); emitErr != nil {
		t.Fatal(emitErr)
	}
	if closeErr := logger.Close(); closeErr != nil {
		t.Fatal(closeErr)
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
	if decodeErr := json.Unmarshal([]byte(lines[3]), &event); decodeErr != nil || event.ID != logging.EventListener || event.CorrelationID != "request-1" ||
		event.Instance != "qualification" || event.Generation != 11 {
		t.Fatal("shared event identity lost", event, decodeErr)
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
		owner, ownerErr := invalid.NewLogger(nil, logging.Options{DisableConsole: true})
		if owner != nil {
			if closeErr := owner.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if ownerErr == nil || owner != nil {
			t.Fatal("unimplemented/misconfigured sink silently accepted", invalid)
		}
	}
}

func TestConfiguredLoggingLimitBoundaries(t *testing.T) {
	t.Parallel()
	for _, field := range []struct {
		name string
		min  int
		max  int
		set  func(*EffectiveLogging, int)
	}{
		{name: "file-size", min: 1, max: 1024, set: func(s *EffectiveLogging, n int) { s.MaxSizeMiB = n }},
		{name: "retention", min: 1, max: 1000, set: func(s *EffectiveLogging, n int) { s.MaxRetainedFiles = n }},
		{name: "queue-events", min: 1, max: 65536, set: func(s *EffectiveLogging, n int) { s.MaxQueueEvents = n }},
		{
			name: "queue-bytes", min: logging.MaxEventBytes, max: 64 << 20,
			set: func(s *EffectiveLogging, n int) { s.MaxQueueBytes = int64(n) },
		},
	} {
		for _, test := range []struct {
			name  string
			value int
			valid bool
		}{
			{name: "below-minimum", value: field.min - 1},
			{name: "minimum", value: field.min, valid: true},
			{name: "maximum", value: field.max, valid: true},
			{name: "above-maximum", value: field.max + 1},
		} {
			t.Run(field.name+"/"+test.name, func(t *testing.T) {
				t.Parallel()
				settings := configuredFileSyslog(t, "tcp", "collector.example.test:514")
				settings.SyslogEnabled = false
				field.set(&settings, test.value)
				owner, err := settings.NewLogger(nil, logging.Options{DisableConsole: true})
				if owner != nil {
					t.Cleanup(func() {
						if closeErr := owner.Close(); closeErr != nil {
							t.Error(closeErr)
						}
					})
				}
				if test.valid {
					if err != nil || owner == nil {
						t.Fatalf("inclusive limit rejected: value=%d error=%v", test.value, err)
					}
					return
				}
				if owner != nil || err == nil || err.Error() != "configured logging limits exceed supported ranges" {
					t.Fatalf("invalid limit accepted or misclassified: value=%d error=%v", test.value, err)
				}
				if _, statErr := os.Stat(settings.FilePath); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("invalid limit created a file sink: %v", statErr)
				}
			})
		}
	}
}

func TestConfiguredLoggingOverridePrecedence(t *testing.T) {
	t.Parallel()
	const sinkError = "configured logger options must not override configured sink bounds"
	const queueError = "configured logger options must not override configured queue bounds"
	for _, test := range []struct {
		name   string
		change func(*EffectiveLogging, *logging.Options)
		want   string
	}{
		{
			name: "local-sink-before-limits",
			change: func(s *EffectiveLogging, _ *logging.Options) {
				s.FileEnabled, s.NativeLocalEnabled, s.EventLogEnabled = false, false, false
				s.MaxSizeMiB = 0
			},
			want: "configured logging requires a local bounded file or Event Log sink",
		},
		{
			name: "limits-before-sink-override",
			change: func(s *EffectiveLogging, o *logging.Options) {
				s.MaxSizeMiB = 0
				o.File = &logging.FileOptions{}
			},
			want: "configured logging limits exceed supported ranges",
		},
		{
			name:   "file-override",
			change: func(_ *EffectiveLogging, o *logging.Options) { o.File = &logging.FileOptions{} },
			want:   sinkError,
		},
		{
			name:   "mirror-override",
			change: func(s *EffectiveLogging, o *logging.Options) { o.MirrorFilePath = s.FilePath + ".other" },
			want:   sinkError,
		},
		{
			name: "native-mirror-requires-configured-file",
			change: func(s *EffectiveLogging, o *logging.Options) {
				s.NativeLocalEnabled, s.FileEnabled = true, false
				o.MirrorFilePath = s.FilePath
			},
			want: sinkError,
		},
		{
			name:   "syslog-override",
			change: func(_ *EffectiveLogging, o *logging.Options) { o.Syslog = &logging.SyslogOptions{} },
			want:   sinkError,
		},
		{
			name:   "eventlog-override",
			change: func(_ *EffectiveLogging, o *logging.Options) { o.EventLog = &logging.EventLogOptions{} },
			want:   sinkError,
		},
		{
			name: "sink-override-before-queue-override",
			change: func(s *EffectiveLogging, o *logging.Options) {
				o.File = &logging.FileOptions{}
				o.Structured = &logging.DispatcherOptions{MaxQueueEvents: s.MaxQueueEvents + 1}
			},
			want: sinkError,
		},
		{
			name: "queue-events-override-before-syslog",
			change: func(s *EffectiveLogging, o *logging.Options) {
				o.Structured = &logging.DispatcherOptions{MaxQueueEvents: s.MaxQueueEvents + 1}
				s.SyslogEnabled, s.SyslogAddress = true, "missing-port"
			},
			want: queueError,
		},
		{
			name: "queue-bytes-override",
			change: func(s *EffectiveLogging, o *logging.Options) {
				o.Structured = &logging.DispatcherOptions{MaxQueueBytes: s.MaxQueueBytes + 1}
			},
			want: queueError,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			settings := configuredFileSyslog(t, "tcp", "collector.example.test:514")
			settings.SyslogEnabled = false
			opts := logging.Options{DisableConsole: true}
			test.change(&settings, &opts)
			owner, err := settings.NewLogger(nil, opts)
			if owner != nil {
				if closeErr := owner.Close(); closeErr != nil {
					t.Error(closeErr)
				}
				t.Fatal("invalid override retained a logger")
			}
			if err == nil || err.Error() != test.want {
				t.Fatalf("validation precedence changed: got %v, want %q", err, test.want)
			}
			if _, statErr := os.Stat(settings.FilePath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("invalid override created a file sink: %v", statErr)
			}
		})
	}
}

func TestConfiguredLoggingNativeMirrorOwnership(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"nil-policy", "default-policy", "exact-policy-timestamped"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			settings := configuredFileSyslog(t, "tcp", "collector.example.test:514")
			settings.SyslogEnabled, settings.NativeLocalEnabled = false, true
			policy := logging.DispatcherOptions{Instance: "ownership-control", Generation: 17}
			opts := logging.Options{DisableConsole: true, MirrorFilePath: settings.FilePath}
			if name != "nil-policy" {
				opts.Structured = &policy
			}
			if name == "exact-policy-timestamped" {
				policy.MaxQueueEvents, policy.MaxQueueBytes = settings.MaxQueueEvents, settings.MaxQueueBytes
				opts.AutoSuffixFile = true
			}
			before := policy
			owner, err := settings.NewLogger(nil, opts)
			if err != nil || owner == nil {
				t.Fatalf("native mirror compatibility rejected: %v", err)
			}
			t.Cleanup(func() {
				if closeErr := owner.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			})
			if policy.MaxQueueEvents != before.MaxQueueEvents || policy.MaxQueueBytes != before.MaxQueueBytes || policy.RequireLocal {
				t.Fatal("constructor modified caller-owned dispatcher bounds or local-sink policy")
			}
			if opts.File != nil || opts.MirrorFilePath != settings.FilePath {
				t.Fatal("constructor modified caller-owned sink options")
			}
			actual := owner.MirrorFilePath()
			if !opts.AutoSuffixFile {
				if actual != settings.FilePath {
					t.Fatalf("configured mirror path changed: %q", actual)
				}
				return
			}
			base := strings.TrimSuffix(settings.FilePath, filepath.Ext(settings.FilePath)) + "-"
			suffix := strings.TrimSuffix(strings.TrimPrefix(actual, base), filepath.Ext(settings.FilePath))
			stamp, err := time.Parse("20060102-150405", suffix)
			if err != nil || logging.TimestampedPath(settings.FilePath, stamp) != actual {
				t.Fatalf("native mirror did not receive exactly one timestamp suffix: %q (%v)", actual, err)
			}
		})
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
	owner, err := settings.NewLogger(nil, opts)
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
