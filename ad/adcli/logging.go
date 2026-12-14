package adcli

import (
	"errors"
	"io"
	"log/slog"
	"strings"
)

// NewLogger constructs a structured [*slog.Logger] from CLI --log-level
// ("off", "debug", "info", "warn", "error") and --log-format ("text", "json")
// values. When level is "off", it returns (nil, nil).
func NewLogger(level, format string, output io.Writer) (*slog.Logger, error) {
	normFormat := strings.ToLower(strings.TrimSpace(format))
	if normFormat != "text" && normFormat != "json" {
		return nil, errors.New("log format must be text or json")
	}
	var minimum slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "off":
		return nil, nil
	case "debug":
		minimum = slog.LevelDebug
	case "info":
		minimum = slog.LevelInfo
	case "warn":
		minimum = slog.LevelWarn
	case "error":
		minimum = slog.LevelError
	default:
		return nil, errors.New("log level must be off, debug, info, warn, or error")
	}
	if output == nil {
		output = io.Discard
	}
	opts := &slog.HandlerOptions{Level: minimum}
	if normFormat == "json" {
		return slog.New(slog.NewJSONHandler(output, opts)), nil
	}
	return slog.New(slog.NewTextHandler(output, opts)), nil
}
