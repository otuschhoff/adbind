package adctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/servicelog"
	"github.com/otuschhoff/adbind/pkg/windowsinstall"
)

const (
	defaultWindowsServiceName    = "adbind"
	defaultServiceCommandTimeout = 30 * time.Second
	serviceStatusExitCode        = 2
)

type statusExit struct{}

func (statusExit) Error() string { return "service is not ready" }
func (statusExit) ExitCode() int { return serviceStatusExitCode }

func commandExitCode(err error) int {
	if err == nil {
		return 0
	}
	if status, ok := errors.AsType[statusExit](err); ok {
		return status.ExitCode()
	}
	return 1
}

type serviceOperation func(context.Context, windowsinstall.ManageOptions) (windowsinstall.ServiceView, error)

func newManageCommand(name string, inspect serviceOperation) *cobra.Command {
	opts := windowsinstall.ManageOptions{Name: defaultWindowsServiceName, Timeout: defaultServiceCommandTimeout}
	jsonOutput := false
	cmd := &cobra.Command{
		Use: name, Short: "Inspect or manage the owned Windows service", Args: cobra.NoArgs,
		SilenceUsage: true, SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := inspect(cmdContext(cmd), opts)
			if err != nil {
				return err
			}
			if err := writeServiceView(cmd.OutOrStdout(), view, jsonOutput); err != nil {
				return err
			}
			if name == "status" && view.Readiness != "ready" {
				return statusExit{}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&opts.Name, "name", defaultWindowsServiceName, "Owned service instance name")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output schema-versioned JSON")
	cmd.Flags().DurationVar(&opts.Timeout, "timeout", defaultServiceCommandTimeout, "Total command deadline (1ms to 30s)")
	if name == "restart" || name == "status" {
		cmd.Flags().BoolVar(&opts.RequireReady, "require-ready", false, "Wait for fully ready listeners, DC roles and logging")
	}
	return cmd
}

func writeServiceView(out io.Writer, view windowsinstall.ServiceView, jsonOutput bool) error {
	if jsonOutput {
		return writeServiceJSON(out, "JSON service status", view)
	}
	if _, err := fmt.Fprintf(out, "%s: SCM=%s readiness=%s PID=%d generation=%d\n",
		view.Name, view.SCMState, view.Readiness, view.ProcessID, view.Generation); err != nil {
		return fmt.Errorf("write service status header: %w", err)
	}
	if !view.Installed {
		return nil
	}
	if _, err := fmt.Fprintf(out, "Startup=%s delayed=%t account=%s\nExecutable=%s\n",
		view.Startup, view.DelayedStart, view.Account, view.Executable); err != nil {
		return fmt.Errorf("write service startup details: %w", err)
	}
	if view.Paths != nil {
		if _, err := fmt.Fprintf(out, "Config=%s\nKeytab=%s\n", view.Paths.Config, view.Paths.Keytab); err != nil {
			return fmt.Errorf("write service paths: %w", err)
		}
	}
	if view.Keytab != nil {
		if _, err := fmt.Fprintf(out, "Keytab validation=%s principal=%s (offline; no password or key material)\n",
			view.Keytab.State, view.Keytab.Identity.Principal); err != nil {
			return fmt.Errorf("write service keytab summary: %w", err)
		}
	}
	if view.Settings != nil {
		if err := writeServiceJSON(out, "effective service settings", struct {
			Settings      *config.WindowsSettings         `json:"effective_settings"`
			Recovery      *windowsinstall.RecoveryPolicy  `json:"recovery"`
			ACLs          []windowsinstall.ACLCheck       `json:"acl_checks"`
			EventLog      *logging.EventLogSourceInfo     `json:"eventlog_source,omitempty"`
			Configuration *windowsinstall.NonSecretConfig `json:"configuration,omitempty"`
		}{view.Settings, view.Recovery, view.ACLs, view.EventLog, view.Configuration}); err != nil {
			return err
		}
	}
	if view.Daemon != nil {
		return writeServiceJSON(out, "daemon status", view.Daemon)
	}
	return nil
}

func writeServiceJSON(out io.Writer, description string, value any) error {
	if err := json.NewEncoder(out).Encode(value); err != nil {
		return fmt.Errorf("write %s: %w", description, err)
	}
	return nil
}

type logQuery func(context.Context, servicelog.Source, servicelog.Options, func(logging.Event) error) error

const (
	logSourceAuto     = "auto"
	logSourceEventLog = "eventlog"
	logSourceFile     = "file"
	logOutputJSON     = "json"
	logOutputShort    = "short"
)

func newLogCommand(inspect serviceOperation, query logQuery) *cobra.Command {
	name, sourceKind, output := defaultWindowsServiceName, logSourceAuto, logOutputShort
	opts := servicelog.Options{Lines: servicelog.DefaultLines}
	jsonOutput, noPager := false, false
	cmd := &cobra.Command{
		Use: "log", Short: "Read local Event Log or retained file history (not remote syslog)", Args: cobra.NoArgs,
		SilenceUsage: true, SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			resolvedOutput, outputErr := resolveLogOutput(output, jsonOutput, cmd.Flags().Changed("output"))
			if outputErr != nil {
				return outputErr
			}
			output = resolvedOutput
			switch sourceKind {
			case logSourceAuto, logSourceEventLog, logSourceFile:
			default:
				return errors.New("--source must be auto, eventlog or file")
			}
			if err := servicelog.ValidateOptions(opts, time.Now()); err != nil {
				return fmt.Errorf("validate service log query options: %w", err)
			}
			ctx := cmdContext(cmd)
			view, err := inspect(ctx, windowsinstall.ManageOptions{Name: name, Timeout: defaultServiceCommandTimeout})
			if err != nil {
				return err
			}
			source, err := localLogSource(view, sourceKind)
			if err != nil {
				return err
			}
			err = query(ctx, source, opts, func(event logging.Event) error {
				return writeLogEvent(cmd.OutOrStdout(), output, event)
			})
			if errors.Is(err, context.Canceled) && ctx.Err() == context.Canceled {
				return nil
			}
			return err
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&name, "name", defaultWindowsServiceName, "Owned service instance name")
	flags.BoolVar(&jsonOutput, "json", false, "Alias for --output json")
	flags.BoolVarP(&opts.Follow, "follow", "f", false, "Follow new records until interrupted")
	flags.IntVarP(&opts.Lines, "lines", "n", servicelog.DefaultLines, "Matching history tail size (0 skips history)")
	flags.StringVar(&opts.Since, "since", "", "Inclusive RFC3339 time or duration such as '10m ago'")
	flags.StringVar(&opts.Until, "until", "", "Inclusive RFC3339 time or duration such as '10m ago'")
	flags.StringVarP(&opts.Priority, "priority", "p", "", "Syslog severity threshold or inclusive range, e.g. warning or err..debug")
	flags.StringVar(&opts.Component, "component", "", "Exact component name")
	flags.Uint32Var(&opts.EventID, "event-id", 0, "Exact stable event ID (0 selects all)")
	flags.StringVar(&opts.Grep, "grep", "", "Regular expression matched against the message")
	flags.StringVar(&output, "output", logOutputShort, "Output format: short or json (UTC)")
	flags.StringVar(&sourceKind, "source", logSourceAuto, "Local source: auto, eventlog or file")
	flags.BoolVar(&noPager, "no-pager", false, "Explicitly disable paging (output is never paged)")
	return cmd
}

func resolveLogOutput(output string, jsonOutput, outputChanged bool) (string, error) {
	if jsonOutput {
		if outputChanged && output != logOutputJSON {
			return "", errors.New("--json conflicts with --output short")
		}
		return logOutputJSON, nil
	}
	if output != logOutputShort && output != logOutputJSON {
		return "", errors.New("--output must be short or json")
	}
	return output, nil
}

func writeLogEvent(w io.Writer, output string, event logging.Event) error {
	if output == logOutputJSON {
		if err := json.NewEncoder(w).Encode(event); err != nil {
			return fmt.Errorf("write json log event: %w", err)
		}
		return nil
	}
	if _, err := fmt.Fprintf(w, "%s priority=%d %s[%d] %s\n",
		event.Timestamp.UTC().Format(time.RFC3339Nano),
		event.Severity,
		event.Component,
		event.ID,
		strconv.Quote(event.Message),
	); err != nil {
		return fmt.Errorf("write text log event: %w", err)
	}
	return nil
}

func localLogSource(view windowsinstall.ServiceView, kind string) (servicelog.Source, error) {
	if kind != logSourceAuto && kind != logSourceEventLog && kind != logSourceFile {
		return servicelog.Source{}, errors.New("invalid local log source")
	}
	if !view.Installed || view.Settings == nil {
		return servicelog.Source{}, errors.New("owned service is not installed; no configured local log source")
	}
	settings := view.Settings.Logging
	if kind == logSourceAuto {
		switch {
		case settings.EventLogEnabled:
			kind = logSourceEventLog
		case settings.FileEnabled:
			kind = logSourceFile
		default:
			return servicelog.Source{}, fmt.Errorf("no queryable local history configured; TCP syslog collector %q is output-only and cannot be queried by service log", settings.SyslogAddress)
		}
	}
	if kind == logSourceEventLog {
		if !settings.EventLogEnabled {
			return servicelog.Source{}, errors.New("event log is not configured for this service")
		}
		return servicelog.Source{Kind: kind, EventSource: view.Name}, nil
	}
	if !settings.FileEnabled {
		return servicelog.Source{}, errors.New("file history is not configured for this service")
	}
	return servicelog.Source{Kind: logSourceFile, Path: settings.FilePath}, nil
}
