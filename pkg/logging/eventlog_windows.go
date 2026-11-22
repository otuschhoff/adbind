package logging

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

const (
	applicationKey = `SYSTEM\CurrentControlSet\Services\EventLog\Application`
	sourceOwner    = "otuschhoff/adbind"
)

// EventLogSink writes structured records to a registered Windows Application
// log source. A single sink worker owns its native handle.
type EventLogSink struct {
	source    string
	handle    windows.Handle
	connected atomic.Bool
	closed    bool
}

// ValidateEventLogMessageFile checks the stable insertion resources without
// executing provider code or modifying registration.
func ValidateEventLogMessageFile(path string) (err error) {
	if pathErr := windowsplatform.ValidateLocalPath(path); pathErr != nil {
		return fmt.Errorf("validate Event Log message file path: %w", pathErr)
	}
	if filepath.Clean(path) != path || strings.Contains(path, ";") {
		return errors.New("Event Log message file requires one canonical local path")
	}
	// Data-only loading never executes code from the provider executable.
	module, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_AS_DATAFILE|windows.LOAD_LIBRARY_AS_IMAGE_RESOURCE)
	if err != nil {
		return fmt.Errorf("load Event Log message resources: %w", err)
	}
	defer func() { err = errors.Join(err, windows.FreeLibrary(module)) }()
	for id := EventLegacy; id <= EventSink; id++ {
		buffer := make([]uint16, 128)
		n, formatErr := windows.FormatMessage(windows.FORMAT_MESSAGE_FROM_HMODULE|windows.FORMAT_MESSAGE_IGNORE_INSERTS,
			uintptr(module), id, 1033, buffer, nil)
		if formatErr != nil || strings.TrimSpace(windows.UTF16ToString(buffer[:n])) != "%1" {
			return errors.Join(errors.New("provider lacks the expected stable Event Log insertion resources"), formatErr)
		}
	}
	return nil
}

func sourceKey(source string) string { return applicationKey + `\` + source }

func ownedSource(key registry.Key) error {
	owner, kind, err := key.GetStringValue("AdbindOwner")
	if err != nil || kind != registry.SZ || owner != sourceOwner {
		return errors.Join(errors.New("refusing an unrelated or unowned Event Log source"), err)
	}
	version, kind, err := key.GetIntegerValue("AdbindSchemaVersion")
	if err != nil || kind != registry.DWORD || version != 1 {
		return errors.Join(errors.New("Event Log source schema ownership is invalid"), err)
	}
	return nil
}

// InstallEventLogSource is an explicit elevated provisioning operation, never
// called by event writes or sink initialization. It does not alter log policy.
func InstallEventLogSource(source, messageFile string) (err error) {
	source, err = eventSource(source)
	if err != nil {
		return err
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("Event Log source registration requires elevation")
	}
	if validateErr := ValidateEventLogMessageFile(messageFile); validateErr != nil {
		return validateErr
	}
	key, existed, err := registry.CreateKey(registry.LOCAL_MACHINE, sourceKey(source), registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("create Event Log source key: %w", err)
	}
	defer func() {
		if key != 0 {
			err = errors.Join(err, key.Close())
		}
	}()
	if existed {
		return updateOwnedEventLogSource(key, messageFile)
	}
	rollback := func(cause error) error {
		closeErr := key.Close()
		key = 0
		return errors.Join(cause, closeErr, registry.DeleteKey(registry.LOCAL_MACHINE, sourceKey(source)))
	}
	for _, write := range []func() error{
		eventLogRegistryValue("EventMessageFile", key.SetStringValue, messageFile),
		eventLogRegistryValue("TypesSupported", key.SetDWordValue, uint32(7)),
		eventLogRegistryValue("AdbindOwner", key.SetStringValue, sourceOwner),
		eventLogRegistryValue("AdbindSchemaVersion", key.SetDWordValue, uint32(1)),
	} {
		if err := write(); err != nil {
			return rollback(err)
		}
	}
	return nil
}

func eventLogRegistryValue[T string | uint32](name string, set func(string, T) error, value T) func() error {
	return func() error {
		if err := set(name, value); err != nil {
			return fmt.Errorf("write Event Log source value %s: %w", name, err)
		}
		return nil
	}
}

func updateOwnedEventLogSource(key registry.Key, messageFile string) error {
	if err := ownedSource(key); err != nil {
		return err
	}
	previous, kind, err := key.GetStringValue("EventMessageFile")
	if err != nil || kind != registry.SZ {
		return errors.Join(errors.New("owned Event Log source has invalid message-file metadata"), err)
	}
	types, kind, err := key.GetIntegerValue("TypesSupported")
	if err != nil || kind != registry.DWORD || types != 7 {
		return errors.Join(errors.New("owned Event Log source has invalid severity metadata"), err)
	}
	if strings.EqualFold(previous, messageFile) {
		return nil
	}
	// An owned update changes only the message-file value, leaving source
	// identity and host/channel policy intact.
	if err := key.SetStringValue("EventMessageFile", messageFile); err != nil {
		return errors.Join(err, key.SetStringValue("EventMessageFile", previous))
	}
	return nil
}

// RemoveEventLogSource deletes only an adbind-owned source registration.
// It requires an elevated process and does not clear existing channel entries.
func RemoveEventLogSource(source string) error {
	source, err := eventSource(source)
	if err != nil {
		return err
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("Event Log source removal requires elevation")
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, sourceKey(source), registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("open Event Log source key for removal: %w", err)
	}
	err = ownedSource(key)
	err = errors.Join(err, key.Close())
	if err != nil {
		return err
	}
	if err := registry.DeleteKey(registry.LOCAL_MACHINE, sourceKey(source)); err != nil {
		return fmt.Errorf("delete Event Log source key: %w", err)
	}
	return nil
}

// InspectEventLogSource validates source ownership, message resources, and
// severity registration, then reads channel capacity and retention settings.
// It does not change the registry.
func InspectEventLogSource(source string) (_ EventLogSourceInfo, err error) {
	source, err = eventSource(source)
	if err != nil {
		return EventLogSourceInfo{}, err
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, sourceKey(source), registry.QUERY_VALUE)
	if err != nil {
		return EventLogSourceInfo{}, fmt.Errorf("open Event Log source key: %w", err)
	}
	defer func() { err = errors.Join(err, key.Close()) }()
	if ownerErr := ownedSource(key); ownerErr != nil {
		return EventLogSourceInfo{}, ownerErr
	}
	path, kind, err := key.GetStringValue("EventMessageFile")
	if err != nil || kind != registry.SZ {
		return EventLogSourceInfo{}, errors.Join(errors.New("invalid Event Log message-file registration"), err)
	}
	if validateErr := ValidateEventLogMessageFile(path); validateErr != nil {
		return EventLogSourceInfo{}, validateErr
	}
	types, kind, err := key.GetIntegerValue("TypesSupported")
	if err != nil || kind != registry.DWORD || types != 7 {
		return EventLogSourceInfo{}, errors.Join(errors.New("invalid Event Log severity registration"), err)
	}
	channel, err := registry.OpenKey(registry.LOCAL_MACHINE, applicationKey, registry.QUERY_VALUE)
	if err != nil {
		return EventLogSourceInfo{}, fmt.Errorf("open Application Event Log channel key: %w", err)
	}
	defer func() { err = errors.Join(err, channel.Close()) }()
	capacity, _, err := channel.GetIntegerValue("MaxSize")
	if err != nil {
		return EventLogSourceInfo{}, fmt.Errorf("read Event Log channel capacity: %w", err)
	}
	retention, _, err := channel.GetIntegerValue("Retention")
	if err != nil {
		return EventLogSourceInfo{}, fmt.Errorf("read Event Log channel retention: %w", err)
	}
	policy := "overwrite_older_than_retention"
	switch retention {
	case 0:
		policy = "overwrite_as_needed"
	case 0xffffffff:
		policy = "never_overwrite"
	}
	return EventLogSourceInfo{
		Source: source, Channel: EventLogChannel, MessageFile: path, SchemaVersion: 1,
		EventIDs: []uint32{EventLegacy, EventListener, EventLoss, EventSink}, TypesSupported: uint32(types),
		CapacityBytes: capacity, RetentionSeconds: retention, OverwritePolicy: policy,
	}, nil
}

// NewEventLogSink opens a write handle for an already provisioned and
// validated source. It does not install or repair the source registration.
func NewEventLogSink(opts EventLogOptions) (*EventLogSink, error) {
	info, err := InspectEventLogSource(opts.Source)
	if err != nil {
		return nil, fmt.Errorf("Event Log source is not provisioned correctly: %w", err)
	}
	source, err := windows.UTF16PtrFromString(info.Source)
	if err != nil {
		return nil, fmt.Errorf("encode Event Log source: %w", err)
	}
	handle, err := windows.RegisterEventSource(nil, source)
	if err != nil {
		return nil, fmt.Errorf("register Event Log write handle: %w", err)
	}
	sink := &EventLogSink{source: info.Source, handle: handle}
	sink.connected.Store(true)
	return sink, nil
}

// Description identifies the Application channel and registered source.
func (s *EventLogSink) Description() SinkDescription {
	return SinkDescription{Destination: EventLogChannel + "/" + s.source, Transport: "eventlog"}
}

// Connected reports whether the sink currently has a registered write handle.
func (s *EventLogSink) Connected() bool { return s.connected.Load() }

func (s *EventLogSink) Write(ctx context.Context, record Record) error {
	if s.closed {
		return os.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("write Event Log record: %w", err)
	}
	bounded, err := eventLogRecord(record)
	if err != nil {
		return err
	}
	kind, err := eventLogType(bounded.Event.Severity)
	if err != nil {
		return err
	}
	if s.handle == 0 {
		sourcePointer, pointerErr := windows.UTF16PtrFromString(s.source)
		if pointerErr != nil {
			return fmt.Errorf("encode Event Log source: %w", pointerErr)
		}
		s.handle, err = windows.RegisterEventSource(nil, sourcePointer)
		if err != nil {
			return fmt.Errorf("reopen Event Log write handle: %w", err)
		}
		s.connected.Store(true)
	}
	message, err := windows.UTF16PtrFromString(strings.TrimSuffix(bounded.Line, "\n"))
	if err != nil {
		return fmt.Errorf("encode Event Log record: %w", err)
	}
	err = windows.ReportEvent(s.handle, kind, 0, bounded.Event.ID, 0, 1, 0, &message, nil)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		s.connected.Store(false)
		err = errors.Join(err, windows.DeregisterEventSource(s.handle))
		s.handle = 0
	}
	return err
}

// Close releases the native write handle and prevents further writes without
// removing the source registration.
func (s *EventLogSink) Close() error {
	s.closed = true
	s.connected.Store(false)
	if s.handle == 0 {
		return nil
	}
	err := windows.DeregisterEventSource(s.handle)
	s.handle = 0
	if err != nil {
		return fmt.Errorf("close Event Log write handle: %w", err)
	}
	return nil
}
