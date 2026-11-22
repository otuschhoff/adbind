//go:build !windows

package logging

import "context"

// EventLogSink is the non-Windows stub; it cannot deliver events.
type EventLogSink struct{}

// NewEventLogSink returns ErrEventLogUnsupported on non-Windows platforms.
func NewEventLogSink(EventLogOptions) (*EventLogSink, error) { return nil, ErrEventLogUnsupported }

func (*EventLogSink) Write(context.Context, Record) error { return ErrEventLogUnsupported }

// Close is a no-op on non-Windows platforms.
func (*EventLogSink) Close() error { return nil }

// InstallEventLogSource returns ErrEventLogUnsupported on non-Windows platforms.
func InstallEventLogSource(string, string) error { return ErrEventLogUnsupported }

// ValidateEventLogMessageFile returns ErrEventLogUnsupported on non-Windows platforms.
func ValidateEventLogMessageFile(string) error { return ErrEventLogUnsupported }

// RemoveEventLogSource returns ErrEventLogUnsupported on non-Windows platforms.
func RemoveEventLogSource(string) error { return ErrEventLogUnsupported }

// InspectEventLogSource returns ErrEventLogUnsupported on non-Windows platforms.
func InspectEventLogSource(string) (EventLogSourceInfo, error) {
	return EventLogSourceInfo{}, ErrEventLogUnsupported
}
