//go:build !windows

package logging

import "context"

type EventLogSink struct{}

func NewEventLogSink(EventLogOptions) (*EventLogSink, error) { return nil, ErrEventLogUnsupported }
func (*EventLogSink) Write(context.Context, Record) error    { return ErrEventLogUnsupported }
func (*EventLogSink) Close() error                           { return nil }
func InstallEventLogSource(string, string) error             { return ErrEventLogUnsupported }
func ValidateEventLogMessageFile(string) error               { return ErrEventLogUnsupported }
func RemoveEventLogSource(string) error                      { return ErrEventLogUnsupported }
func InspectEventLogSource(string) (EventLogSourceInfo, error) {
	return EventLogSourceInfo{}, ErrEventLogUnsupported
}
