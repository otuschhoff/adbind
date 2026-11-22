package logging

import (
	"errors"
	"strings"
)

const (
	// DefaultEventSource is used when the caller leaves the source name empty.
	DefaultEventSource = "adbind"
	// EventLogChannel is the Windows channel used for all supported sources.
	EventLogChannel = "Application"
	// EventLogMessageLimit caps JSON size to leave room for UTF-16 and native record overhead.
	EventLogMessageLimit = 24 << 10
)

// ErrEventLogUnsupported is returned by Event Log operations on non-Windows platforms.
var ErrEventLogUnsupported = errors.New("Windows Event Log is unsupported on this platform")

// EventLogOptions selects a pre-provisioned source in the Application channel.
// An empty source uses DefaultEventSource.
type EventLogOptions struct {
	Source string
}

// EventLogSourceInfo describes a validated source registration and its channel's
// capacity and retention policy.
type EventLogSourceInfo struct {
	Source           string   `json:"source"`
	Channel          string   `json:"channel"`
	MessageFile      string   `json:"message_file"`
	SchemaVersion    uint32   `json:"schema_version"`
	EventIDs         []uint32 `json:"event_ids"`
	TypesSupported   uint32   `json:"types_supported"`
	CapacityBytes    uint64   `json:"capacity_bytes"`
	RetentionSeconds uint64   `json:"retention_seconds"`
	OverwritePolicy  string   `json:"overwrite_policy"`
}

func eventSource(source string) (string, error) {
	if source == "" {
		source = DefaultEventSource
	}
	if len(source) > 128 || source != DefaultEventSource && !strings.HasPrefix(source, DefaultEventSource+"-") {
		return "", errors.New("Event Log source must be adbind or an adbind-owned name")
	}
	for _, c := range source {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return "", errors.New("invalid Event Log source name")
		}
	}
	return source, nil
}

func eventLogRecord(record Record) (Record, error) {
	if record.Event.ID < EventLegacy || record.Event.ID > EventSink {
		return Record{}, errors.New("Event Log event ID has no registered message resource")
	}
	// UTF-16 insertion strings plus native record overhead must remain below
	// Windows' 61,440-byte event limit. Truncate through the shared schema.
	return encodeEventLimit(record.Event, EventLogMessageLimit)
}

func eventLogType(severity Severity) (uint16, error) {
	switch {
	case severity >= SevEmerg && severity <= SevError:
		return 1, nil
	case severity == SevWarn:
		return 2, nil
	case severity >= 5 && severity <= SevDebug:
		return 4, nil
	default:
		return 0, errors.New("invalid Event Log severity")
	}
}
