package logging

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
)

// Slog returns a *slog.Logger that routes structured records into l.Emit.
// A nil Logger returns nil so callers can pass it directly to observe.Hooks.
func (l *Logger) Slog() *slog.Logger {
	if l == nil {
		return nil
	}
	return slog.New(&slogHandler{logger: l})
}

type slogHandler struct {
	logger *Logger
	groups []string
	attrs  []slog.Attr
}

func (h *slogHandler) Enabled(_ context.Context, level slog.Level) bool {
	if h == nil || h.logger == nil {
		return false
	}
	if level < slog.LevelInfo {
		return h.logger.debugEnabled
	}
	return true
}

func (h *slogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	next := &slogHandler{
		logger: h.logger,
		groups: slices.Clone(h.groups),
		attrs:  make([]slog.Attr, 0, len(h.attrs)+len(attrs)),
	}
	next.attrs = append(next.attrs, h.attrs...)
	for _, attr := range attrs {
		next.attrs = append(next.attrs, qualifySlogAttr(h.groups, attr))
	}
	return next
}

func (h *slogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	next := &slogHandler{
		logger: h.logger,
		groups: make([]string, 0, len(h.groups)+1),
		attrs:  slices.Clone(h.attrs),
	}
	next.groups = append(next.groups, h.groups...)
	next.groups = append(next.groups, name)
	return next
}

func (h *slogHandler) Handle(_ context.Context, record slog.Record) error {
	if !h.Enabled(context.Background(), record.Level) {
		return nil
	}
	event := Event{
		ID:        EventLegacy,
		Timestamp: record.Time,
		Severity:  slogLevelToSeverity(record.Level),
		Component: "sdk",
	}
	var fields []string
	apply := func(attr slog.Attr) {
		applySlogAttr(&event, &fields, attr)
	}
	for _, attr := range h.attrs {
		apply(attr)
	}
	record.Attrs(func(attr slog.Attr) bool {
		apply(qualifySlogAttr(h.groups, attr))
		return true
	})
	switch {
	case len(fields) == 0:
		event.Message = record.Message
	case record.Message == "":
		event.Message = strings.Join(fields, " ")
	default:
		event.Message = record.Message + " " + strings.Join(fields, " ")
	}
	return h.logger.Emit(event)
}

func slogLevelToSeverity(level slog.Level) Severity {
	switch {
	case level < slog.LevelInfo:
		return SevDebug
	case level < slog.LevelWarn:
		return SevInfo
	case level < slog.LevelError:
		return SevWarn
	default:
		return SevError
	}
}

func qualifySlogAttr(groups []string, attr slog.Attr) slog.Attr {
	attr.Value = attr.Value.Resolve()
	if len(groups) == 0 || attr.Equal(slog.Attr{}) {
		return attr
	}
	if attr.Value.Kind() == slog.KindGroup {
		if attr.Key != "" {
			groups = append(slices.Clone(groups), attr.Key)
		}
		nested := attr.Value.Group()
		qualified := make([]any, 0, len(nested))
		for _, child := range nested {
			qualified = append(qualified, qualifySlogAttr(groups, child))
		}
		return slog.Group("", qualified...)
	}
	attr.Key = strings.Join(groups, ".") + "." + attr.Key
	return attr
}

func applySlogAttr(event *Event, fields *[]string, attr slog.Attr) {
	attr.Value = attr.Value.Resolve()
	if attr.Equal(slog.Attr{}) {
		return
	}
	if attr.Value.Kind() == slog.KindGroup {
		applySlogGroupAttr(event, fields, attr)
		return
	}
	if applySlogKnownAttr(event, attr) {
		return
	}
	*fields = append(*fields, fmt.Sprintf("%s=%s", attr.Key, attr.Value.String()))
}

func applySlogGroupAttr(event *Event, fields *[]string, attr slog.Attr) {
	prefix := attr.Key
	for _, child := range attr.Value.Group() {
		if prefix != "" && child.Key != "" {
			child.Key = prefix + "." + child.Key
		}
		applySlogAttr(event, fields, child)
	}
}

func applySlogKnownAttr(event *Event, attr slog.Attr) bool {
	switch attr.Key {
	case "component":
		if value := strings.TrimSpace(attr.Value.String()); value != "" {
			event.Component = value
		}
		return true
	case "outcome":
		event.Outcome = attr.Value.String()
		return true
	case "reason":
		event.ErrorCode = attr.Value.String()
		return true
	case "server":
		if value := strings.TrimSpace(attr.Value.String()); value != "" {
			event.Endpoint = value
		}
		return true
	case "address":
		if event.Endpoint == "" {
			event.Endpoint = strings.TrimSpace(attr.Value.String())
		}
		return true
	case "duration":
		if attr.Value.Kind() == slog.KindDuration && attr.Value.Duration() >= 0 {
			event.Duration = attr.Value.Duration().Nanoseconds()
			return true
		}
	case "duration_ms":
		if event.Duration == 0 && attr.Value.Kind() == slog.KindInt64 && attr.Value.Int64() >= 0 {
			event.Duration = attr.Value.Int64() * int64(time.Millisecond)
			return true
		}
	}
	return false
}
