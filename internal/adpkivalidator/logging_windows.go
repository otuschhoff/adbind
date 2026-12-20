//go:build windows

package adpkivalidator

import (
	"cmp"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc/eventlog"
)

// EventCreate.exe message resources cover event IDs 1..1000.
const (
	winEventIDInfo  uint32 = 100
	winEventIDWarn  uint32 = 200
	winEventIDError uint32 = 300
)

func openPlatformNativeHandler(cfg LoggingConfig, lvl slog.Level, runningAsService bool) (slog.Handler, func() error, bool, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.EventLog.Enabled))
	if mode == "" {
		mode = modeAuto
	}
	if mode == modeFalse {
		return nil, nil, false, nil
	}
	if mode == modeAuto && !runningAsService {
		return nil, nil, false, nil
	}

	source := cmp.Or(strings.TrimSpace(cfg.EventLog.Source), defaultServiceName)
	el, err := eventlog.Open(source)
	if err != nil {
		if mode == modeTrue {
			return nil, nil, false, fmt.Errorf("open Windows Event Log source %q: %w", source, err)
		}
		return nil, nil, false, nil
	}

	handler := &sinkSlogHandler{
		minLevel: lvl,
		write: func(level slog.Level, _ time.Time, msg string) error {
			return writeWindowsEventLog(el, level, msg)
		},
	}
	return handler, el.Close, runningAsService, nil
}

func writeWindowsEventLog(el *eventlog.Log, level slog.Level, msg string) error {
	switch {
	case level >= slog.LevelError:
		if err := el.Error(winEventIDError, msg); err != nil {
			return fmt.Errorf("write Windows Event Log error: %w", err)
		}
	case level >= slog.LevelWarn:
		if err := el.Warning(winEventIDWarn, msg); err != nil {
			return fmt.Errorf("write Windows Event Log warning: %w", err)
		}
	default:
		if err := el.Info(winEventIDInfo, msg); err != nil {
			return fmt.Errorf("write Windows Event Log info: %w", err)
		}
	}
	return nil
}
