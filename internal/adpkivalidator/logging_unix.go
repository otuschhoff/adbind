//go:build !windows

package adpkivalidator

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/coreos/go-systemd/v22/journal"
)

func isRunningUnderSystemd() bool {
	return os.Getenv("INVOCATION_ID") != "" ||
		os.Getenv("JOURNAL_STREAM") != "" ||
		os.Getenv("NOTIFY_SOCKET") != ""
}

func openPlatformNativeHandler(cfg LoggingConfig, lvl slog.Level, runningAsService bool) (slog.Handler, func() error, bool, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Journal))
	if mode == "" {
		mode = modeAuto
	}
	if mode == modeFalse {
		return nil, nil, false, nil
	}

	underSystemd := runningAsService || isRunningUnderSystemd()
	if mode == modeAuto && !underSystemd {
		return nil, nil, false, nil
	}

	if !journal.Enabled() {
		if mode == modeTrue {
			return nil, nil, false, errors.New("systemd journal socket is not available (logging.journal=true)")
		}
		return nil, nil, false, nil
	}

	journalFields := map[string]string{
		"SYSLOG_IDENTIFIER": defaultServiceName,
	}
	handler := &sinkSlogHandler{
		minLevel: lvl,
		write: func(level slog.Level, _ time.Time, msg string) error {
			if err := journal.Send(msg, slogLevelToJournalPriority(level), journalFields); err != nil {
				return fmt.Errorf("send systemd journal entry: %w", err)
			}
			return nil
		},
	}
	return handler, nil, underSystemd, nil
}

func slogLevelToJournalPriority(level slog.Level) journal.Priority {
	switch {
	case level < slog.LevelInfo:
		return journal.PriDebug
	case level < slog.LevelWarn:
		return journal.PriInfo
	case level < slog.LevelError:
		return journal.PriWarning
	default:
		return journal.PriErr
	}
}
