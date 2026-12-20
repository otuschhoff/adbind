package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

const (
	syslogDrainTimeout = 3 * time.Second
	maxSyslogCABytes   = 1 << 20
)

func parseSlogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("unsupported logging.level %q (want debug, info, warn, or error)", raw)
	}
}

func newValidatorLogger(cfg LoggingConfig, w io.Writer, runningAsService bool) (*slog.Logger, func() error, error) {
	lvl, err := parseSlogLevel(cfg.Level)
	if err != nil {
		return nil, nil, err
	}

	var handlers []slog.Handler
	var closers []func() error
	closeAll := func() error {
		var closeErr error
		for _, fn := range closers {
			closeErr = errors.Join(closeErr, fn())
		}
		return closeErr
	}

	nativeHandler, nativeClose, suppressConsole, err := openPlatformNativeHandler(cfg, lvl, runningAsService)
	if err != nil {
		return nil, nil, err
	}
	if nativeHandler != nil {
		handlers = append(handlers, nativeHandler)
	}
	if nativeClose != nil {
		closers = append(closers, nativeClose)
	}

	if !suppressConsole && w != nil {
		consoleHandler, consoleErr := newConsoleHandler(cfg.Format, lvl, w)
		if consoleErr != nil {
			_ = closeAll()
			return nil, nil, consoleErr
		}
		handlers = append(handlers, consoleHandler)
	}

	if cfg.Syslog.Enabled {
		syslogHandler, syslogClose, syslogErr := openSyslogHandler(cfg.Syslog, lvl)
		if syslogErr != nil {
			_ = closeAll()
			return nil, nil, syslogErr
		}
		handlers = append(handlers, syslogHandler)
		closers = append(closers, syslogClose)
	}

	if len(handlers) == 0 {
		return slog.New(slog.DiscardHandler), closeAll, nil
	}
	if len(handlers) == 1 {
		return slog.New(handlers[0]), closeAll, nil
	}
	return slog.New(&fanoutHandler{handlers: handlers}), closeAll, nil
}

func newConsoleHandler(format string, lvl slog.Level, w io.Writer) (slog.Handler, error) {
	opts := &slog.HandlerOptions{Level: lvl}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", logFormatText:
		return slog.NewTextHandler(w, opts), nil
	case logFormatJSON:
		return slog.NewJSONHandler(w, opts), nil
	default:
		return nil, fmt.Errorf("unsupported logging.format %q (want text or json)", format)
	}
}

func openSyslogHandler(cfg SyslogLoggingConfig, lvl slog.Level) (slog.Handler, func() error, error) {
	transport := strings.ToLower(strings.TrimSpace(cfg.Transport))
	if transport == "" {
		transport = syslogTransportTLS
	}

	var tlsCfg *tls.Config
	if transport == syslogTransportTLS {
		var err error
		tlsCfg, err = buildSyslogTLSConfig(cfg.CAFile)
		if err != nil {
			return nil, nil, err
		}
	}

	sink, err := logging.NewSyslogSink(logging.SyslogOptions{
		Address:   cfg.Address,
		Transport: transport,
		Hostname:  cfg.Hostname,
		TLS:       tlsCfg,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("initialize syslog sink: %w", err)
	}

	dispatcher, err := logging.NewDispatcher(logging.DispatcherOptions{}, logging.SinkSpec{
		Name: "syslog",
		Sink: sink,
	})
	if err != nil {
		_ = sink.Close()
		return nil, nil, fmt.Errorf("initialize syslog dispatcher: %w", err)
	}

	closeFn := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), syslogDrainTimeout)
		defer cancel()
		return dispatcher.Close(ctx)
	}
	handler := &sinkSlogHandler{
		minLevel: lvl,
		write: func(level slog.Level, ts time.Time, msg string) error {
			if emitErr := dispatcher.Emit(logging.Event{
				ID:        logging.EventLegacy,
				Timestamp: ts,
				Severity:  slogLevelToSyslogSeverity(level),
				Component: defaultServiceName,
				Message:   msg,
			}); emitErr != nil {
				return fmt.Errorf("emit syslog event: %w", emitErr)
			}
			return nil
		},
	}
	return handler, closeFn, nil
}

func buildSyslogTLSConfig(caFile string) (*tls.Config, error) {
	if strings.TrimSpace(caFile) == "" {
		return &tls.Config{MinVersion: tls.VersionTLS12}, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	f, err := os.Open(caFile) //nolint:gosec // Operator-configured CA bundle path for TLS syslog.
	if err != nil {
		return nil, fmt.Errorf("open syslog CA file %q: %w", caFile, err)
	}
	defer func() { _ = f.Close() }()
	pemBytes, err := io.ReadAll(io.LimitReader(f, maxSyslogCABytes+1))
	if err != nil {
		return nil, fmt.Errorf("read syslog CA file %q: %w", caFile, err)
	}
	if len(pemBytes) > maxSyslogCABytes {
		return nil, fmt.Errorf("syslog CA file %q exceeds %d bytes", caFile, maxSyslogCABytes)
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid PEM certificates found in syslog CA file %q", caFile)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, nil
}

type fanoutHandler struct {
	handlers []slog.Handler
}

func (f *fanoutHandler) Enabled(ctx context.Context, level slog.Level) bool {
	for _, h := range f.handlers {
		if h.Enabled(ctx, level) {
			return true
		}
	}
	return false
}

func (f *fanoutHandler) Handle(ctx context.Context, rec slog.Record) error {
	var err error
	lastIdx := -1
	for i, h := range f.handlers {
		if h.Enabled(ctx, rec.Level) {
			lastIdx = i
		}
	}
	for i, h := range f.handlers {
		if !h.Enabled(ctx, rec.Level) {
			continue
		}
		if i == lastIdx {
			err = errors.Join(err, h.Handle(ctx, rec))
		} else {
			err = errors.Join(err, h.Handle(ctx, rec.Clone()))
		}
	}
	return err
}

func (f *fanoutHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithAttrs(attrs)
	}
	return &fanoutHandler{handlers: next}
}

func (f *fanoutHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return f
	}
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithGroup(name)
	}
	return &fanoutHandler{handlers: next}
}

type sinkSlogHandler struct {
	minLevel    slog.Level
	write       func(level slog.Level, ts time.Time, msg string) error
	groupPrefix string
	attrs       []slog.Attr
}

func (h *sinkSlogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.minLevel
}

func (h *sinkSlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	return &sinkSlogHandler{
		minLevel:    h.minLevel,
		write:       h.write,
		groupPrefix: h.groupPrefix,
		attrs:       append(slices.Clone(h.attrs), qualifyAttrs(h.groupPrefix, attrs)...),
	}
}

func (h *sinkSlogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &sinkSlogHandler{
		minLevel:    h.minLevel,
		write:       h.write,
		groupPrefix: h.groupPrefix + name + ".",
		attrs:       slices.Clone(h.attrs),
	}
}

func (h *sinkSlogHandler) Handle(_ context.Context, rec slog.Record) error {
	if rec.Level < h.minLevel {
		return nil
	}
	return h.write(rec.Level, rec.Time, formatRecordText(rec, h.groupPrefix, h.attrs))
}

func slogLevelToSyslogSeverity(level slog.Level) logging.Severity {
	switch {
	case level < slog.LevelInfo:
		return logging.SevDebug
	case level < slog.LevelWarn:
		return logging.SevInfo
	case level < slog.LevelError:
		return logging.SevWarn
	default:
		return logging.SevError
	}
}

func qualifyAttrs(prefix string, attrs []slog.Attr) []slog.Attr {
	if prefix == "" {
		return attrs
	}
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		if a.Key != "" {
			a.Key = prefix + a.Key
		}
		out[i] = a
	}
	return out
}

func formatRecordText(rec slog.Record, groupPrefix string, baseAttrs []slog.Attr) string {
	var b strings.Builder
	writeSafeLogToken(&b, rec.Message, false)
	writeAttr := func(a slog.Attr) {
		a.Value = a.Value.Resolve()
		if a.Equal(slog.Attr{}) {
			return
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		writeSafeLogToken(&b, a.Key, true)
		b.WriteByte('=')
		writeSafeLogToken(&b, a.Value.String(), true)
	}
	for _, a := range baseAttrs {
		writeAttr(a)
	}
	rec.Attrs(func(a slog.Attr) bool {
		if groupPrefix != "" && a.Key != "" {
			a.Key = groupPrefix + a.Key
		}
		writeAttr(a)
		return true
	})
	return b.String()
}

// writeSafeLogToken prevents log-line injection by quoting values containing
// control characters, quotes, whitespace, or '=' (when quoteSpaces is true).
func writeSafeLogToken(b *strings.Builder, s string, quoteSpaces bool) {
	needsQuote := false
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c == 0x7f || (quoteSpaces && (c == ' ' || c == '=' || c == '"')) {
			needsQuote = true
			break
		}
	}
	if needsQuote {
		b.WriteString(strconv.Quote(s))
		return
	}
	b.WriteString(s)
}
