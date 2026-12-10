package logging

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxEventBytes limits a serialized JSON event including its trailing newline.
const MaxEventBytes = 64 << 10

// These stable event IDs identify legacy messages, listener events, queue
// losses, and sink diagnostics in the structured schema and Windows provider.
const (
	EventLegacy   uint32 = 1000
	EventListener uint32 = 1001
	EventLoss     uint32 = 1002
	EventSink     uint32 = 1003
)

// Event deliberately has no arbitrary fields, raw error, or payload attachment.
// Callers must not place credentials or protocol payloads in diagnostic text.
type Event struct {
	SchemaVersion int       `json:"schema_version"`
	Timestamp     time.Time `json:"timestamp"`
	Severity      Severity  `json:"severity"`
	ID            uint32    `json:"event_id"`
	Instance      string    `json:"service_instance"`
	Generation    uint64    `json:"configuration_generation"`
	Component     string    `json:"component"`
	CorrelationID string    `json:"correlation_id"`
	Endpoint      string    `json:"endpoint"`
	Outcome       string    `json:"outcome"`
	Duration      int64     `json:"duration_ns"`
	ErrorCode     string    `json:"error_code"`
	Message       string    `json:"message"`
	Dropped       uint64    `json:"dropped_events,omitempty"`
	Truncated     bool      `json:"truncated,omitempty"`
	OriginalBytes int       `json:"original_message_bytes,omitempty"`
}

// Record is a bounded, immutable serialized event shared by sinks.
type Record struct {
	Event Event
	Line  string
}

func sensitiveText(text string) bool {
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"password", "passwd", "pwd=", "pwd:", "secret", "token", "ticket", "authorization",
		"sasl", "keytab bytes", "keytab material", "private key", "private-key", "credential=", "credential:",
		"raw ldap", "packet dump", "-----begin", "--keytab=", "--password", "://",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func boundedText(text string, limit int, truncated *bool) string {
	if len(text) > limit {
		text = text[:limit]
		*truncated = true
	}
	text = strings.ToValidUTF8(text, "?")
	if sensitiveText(text) {
		return "[redacted credential-sensitive diagnostic]"
	}
	return strings.Clone(text)
}

const (
	maxSafeCodeLen       = 64
	minEventSerialLimit  = 1024
	maxEventFieldLen     = 128
	maxEventEndpointLen  = 512
	messageTruncateRatio = 2
)

func safeCode(code string) string {
	if len(code) > maxSafeCodeLen {
		return "invalid_code"
	}
	for _, c := range code {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-', c == '.':
		default:
			return "invalid_code"
		}
	}
	return code
}

// EncodeEvent validates the event and returns normalized metadata and a
// newline-terminated JSON record. Text is bounded and screened for sensitive
// markers; callers must still keep secrets out of events.
func EncodeEvent(event Event) (Record, error) {
	return encodeEventLimit(event, MaxEventBytes)
}

func encodeEventLimit(event Event, limit int) (Record, error) {
	if limit < minEventSerialLimit || limit > MaxEventBytes {
		return Record{}, errors.New("invalid structured event serialization limit")
	}
	if event.ID == 0 || event.Severity < SevEmerg || event.Severity > SevDebug || event.Duration < 0 {
		return Record{}, errors.New("invalid structured logging event")
	}
	event.SchemaVersion = 1
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	} else {
		event.Timestamp = event.Timestamp.UTC()
	}
	original := max(len(event.Message), event.OriginalBytes)
	event.Instance = boundedText(event.Instance, maxEventFieldLen, &event.Truncated)
	event.Component = boundedText(event.Component, maxEventFieldLen, &event.Truncated)
	event.CorrelationID = boundedText(event.CorrelationID, maxEventFieldLen, &event.Truncated)
	event.Endpoint = boundedText(event.Endpoint, maxEventEndpointLen, &event.Truncated)
	event.Outcome = boundedText(event.Outcome, maxEventFieldLen, &event.Truncated)
	event.ErrorCode = safeCode(event.ErrorCode)
	event.Message = boundedText(event.Message, MaxEventBytes, &event.Truncated)
	if event.Truncated {
		event.OriginalBytes = original
	}
	for {
		data, err := json.Marshal(event)
		if err != nil {
			return Record{}, fmt.Errorf("marshal structured log event: %w", err)
		}
		excess := len(data) + 1 - limit
		if excess <= 0 {
			return Record{Event: event, Line: string(data) + "\n"}, nil
		}
		if len(event.Message) == 0 {
			return Record{}, errors.New("event metadata exceeds serialization limit")
		}
		event.Message = shortenEventMessage(event.Message, excess)
		event.Truncated, event.OriginalBytes = true, original
	}
}

func shortenEventMessage(message string, excess int) string {
	length := len(message) - min(excess, (len(message)+1)/messageTruncateRatio)
	for length > 0 && !utf8.RuneStart(message[length]) {
		length--
	}
	return strings.Clone(message[:length])
}
