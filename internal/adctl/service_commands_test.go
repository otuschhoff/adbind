package adctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/servicelog"
	"github.com/otuschhoff/adbind/pkg/windowsinstall"
)

type foreignExit struct{}

func (foreignExit) Error() string { return "external command failed" }
func (foreignExit) ExitCode() int { return 9 }

func TestExitCodesPreserveExistingNonServiceFailures(t *testing.T) {
	if commandExitCode(foreignExit{}) != 1 || commandExitCode(fmt.Errorf("wrapped: %w", statusExit{})) != 2 {
		t.Fatal("service exit handling changed unrelated command errors")
	}
}

func TestServiceStatusExitSchemaAndFlags(t *testing.T) {
	for _, state := range []string{"ready", "degraded", "unavailable"} {
		t.Run(state, func(t *testing.T) {
			cmd := newManageCommand("status", func(_ context.Context, opts windowsinstall.ManageOptions) (windowsinstall.ServiceView, error) {
				if opts.Name != "adbind-fixture" || !opts.RequireReady || opts.Timeout != time.Second {
					t.Fatal("flags not forwarded", opts)
				}
				return windowsinstall.ServiceView{SchemaVersion: 1, Name: opts.Name, SCMState: "running", Readiness: state}, nil
			})
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"--name", "adbind-fixture", "--timeout", "1s", "--require-ready", "--json"})
			err := cmd.Execute()
			want := 2
			if state == "ready" {
				want = 0
			}
			if commandExitCode(err) != want {
				t.Fatal("wrong exit", err)
			}
			var view windowsinstall.ServiceView
			if err := json.Unmarshal(out.Bytes(), &view); err != nil || view.SchemaVersion != 1 || view.Readiness != state {
				t.Fatal("wrong status schema", out.String(), err)
			}
		})
	}
}

func TestServiceInspectionFailureDoesNotPrintSuccess(t *testing.T) {
	cause := errors.New("access denied")
	for _, name := range []string{"show", "status", "restart", "disable"} {
		cmd := newManageCommand(name, func(context.Context, windowsinstall.ManageOptions) (windowsinstall.ServiceView, error) {
			return windowsinstall.ServiceView{SchemaVersion: 1}, cause
		})
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"--json"})
		err := cmd.Execute()
		if commandExitCode(err) != 1 || !errors.Is(err, cause) || out.Len() != 0 {
			t.Fatal(name, "inspection failure became success", err, out.String())
		}
	}
}

func TestLogCLIValidatesBeforeInspectingAndForwardsFilters(t *testing.T) {
	for _, args := range [][]string{
		{"--grep", "["},
		{"--source", "syslog"},
		{"--output", "xml"},
		{"--since", "yesterday"},
		{"--since", "2026-10-09T00:00:00Z", "--until", "2026-10-08T00:00:00Z"},
		{"--priority", "bogus"},
		{"--lines", "-1"},
		{"--json", "--output", "short"},
	} {
		inspected := false
		cmd := newLogCommand(func(context.Context, windowsinstall.ManageOptions) (windowsinstall.ServiceView, error) {
			inspected = true
			return windowsinstall.ServiceView{}, nil
		}, nil)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil || inspected {
			t.Fatal("invalid log filter reached host", args, err)
		}
	}
	view := windowsinstall.ServiceView{
		SchemaVersion: 1, Name: "adbind-fixture", Installed: true,
		Settings: &config.WindowsSettings{Logging: config.EffectiveLogging{FileEnabled: true, FilePath: "family.jsonl"}},
	}
	cmd := newLogCommand(func(_ context.Context, opts windowsinstall.ManageOptions) (windowsinstall.ServiceView, error) {
		if opts.Name != view.Name {
			t.Fatal("name lost", opts)
		}
		return view, nil
	}, func(_ context.Context, source servicelog.Source, opts servicelog.Options, emit func(logging.Event) error) error {
		if source.Kind != "file" || source.Path != "family.jsonl" || !opts.Follow || opts.Lines != 3 ||
			opts.Priority != "warning" || opts.Component != "listener.ldap" || opts.EventID != 1001 || opts.Grep != "ready" {
			t.Fatal("query flags lost", source, opts)
		}
		return emit(logging.Event{SchemaVersion: 1, ID: 1001, Severity: logging.SevWarn, Timestamp: time.Now().UTC(), Message: "ready"})
	})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{
		"--name", view.Name, "-f", "-n", "3", "-p", "warning", "--component", "listener.ldap",
		"--event-id", "1001", "--grep", "ready", "--json", "--no-pager",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var event logging.Event
	if err := json.Unmarshal(out.Bytes(), &event); err != nil || event.ID != 1001 {
		t.Fatal(out.String(), err)
	}
}

func TestLocalLogSourceAutoSelectionAndSyslogLimitation(t *testing.T) {
	view := windowsinstall.ServiceView{Installed: true, Name: "adbind-fixture", Settings: &config.WindowsSettings{
		Logging: config.EffectiveLogging{EventLogEnabled: true, FileEnabled: true, FilePath: "family.jsonl"},
	}}
	source, err := localLogSource(view, "auto")
	if err != nil || source.Kind != "eventlog" || source.EventSource != view.Name {
		t.Fatal("auto merged or selected wrong sink", source, err)
	}
	view.Settings.Logging.EventLogEnabled = false
	if source, err := localLogSource(view, "auto"); err != nil || source.Kind != "file" {
		t.Fatal("file fallback", source, err)
	}
	view.Settings.Logging.FileEnabled = false
	view.Settings.Logging.SyslogAddress = "syslog.example.test:514"
	if _, err := localLogSource(view, "auto"); err == nil || !strings.Contains(err.Error(), "syslog.example.test:514") ||
		!strings.Contains(err.Error(), "output-only") {
		t.Fatal("remote history limitation missing", err)
	}
}

func TestLogEmptySuccessAndSourceFailureAreDistinct(t *testing.T) {
	view := windowsinstall.ServiceView{Installed: true, Name: "adbind-test", Settings: &config.WindowsSettings{
		Logging: config.EffectiveLogging{EventLogEnabled: true},
	}}
	cause := errors.New("corrupt archive")
	for _, queryErr := range []error{nil, cause} {
		cmd := newLogCommand(func(context.Context, windowsinstall.ManageOptions) (windowsinstall.ServiceView, error) {
			return view, nil
		}, func(context.Context, servicelog.Source, servicelog.Options, func(logging.Event) error) error {
			return queryErr
		})
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(nil)
		err := cmd.Execute()
		if !errors.Is(err, queryErr) || out.Len() != 0 {
			t.Fatal("empty and failure confused", err, out.String())
		}
	}
}
