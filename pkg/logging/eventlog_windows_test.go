package logging

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func nativeSourceEvents(source string) (_ map[Severity]Event, err error) {
	advapi := windows.NewLazySystemDLL("advapi32.dll")
	open := advapi.NewProc("OpenEventLogW")
	read := advapi.NewProc("ReadEventLogW")
	closeLog := advapi.NewProc("CloseEventLog")
	name, err := windows.UTF16PtrFromString(EventLogChannel)
	if err != nil {
		return nil, err
	}
	handle, _, callErr := open.Call(0, uintptr(unsafe.Pointer(name)))
	if handle == 0 {
		return nil, callErr
	}
	defer func() {
		ok, _, closeErr := closeLog.Call(handle)
		if ok == 0 {
			err = errors.Join(err, closeErr)
		}
	}()
	events := make(map[Severity]Event)
	var buffer [64 << 10]byte
	for page := 0; page < 64; page++ {
		var used, required uint32
		ok, _, callErr := read.Call(handle, 1|8, 0, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&required)))
		if ok == 0 {
			if errors.Is(callErr, windows.ERROR_HANDLE_EOF) {
				return events, nil
			}
			return nil, callErr
		}
		if used > uint32(len(buffer)) || used == 0 {
			return nil, errors.New("invalid native Event Log buffer")
		}
		for offset := uint32(0); offset < used; {
			record := buffer[offset:used]
			if len(record) < 56 {
				return nil, errors.New("truncated native Event Log record")
			}
			length := binary.LittleEndian.Uint32(record)
			if length < 60 || uint64(length) > uint64(len(record)) {
				return nil, errors.New("invalid native Event Log record length")
			}
			record = record[:length]
			text := func(start uint32) (string, error) {
				if start >= length || start%2 != 0 {
					return "", errors.New("invalid native UTF-16 offset")
				}
				var units []uint16
				for at := start; at+1 < length; at += 2 {
					c := binary.LittleEndian.Uint16(record[at:])
					if c == 0 {
						return windows.UTF16ToString(units), nil
					}
					units = append(units, c)
				}
				return "", errors.New("unterminated native UTF-16 string")
			}
			actualSource, err := text(56)
			if err != nil {
				return nil, err
			}
			offset += length
			if actualSource != source {
				continue
			}
			if binary.LittleEndian.Uint16(record[26:]) != 1 {
				return nil, errors.New("unexpected adbind insertion-string count")
			}
			message, err := text(binary.LittleEndian.Uint32(record[36:]))
			if err != nil {
				return nil, err
			}
			var event Event
			if unmarshalErr := json.Unmarshal([]byte(message), &event); unmarshalErr != nil {
				return nil, unmarshalErr
			}
			kind, err := eventLogType(event.Severity)
			if err != nil || event.ID != binary.LittleEndian.Uint32(record[20:]) ||
				kind != binary.LittleEndian.Uint16(record[24:]) {
				return nil, errors.New("native ID/severity round-trip mismatch")
			}
			events[event.Severity] = event
		}
		if len(events) == 8 {
			return events, nil
		}
	}
	return nil, errors.New("bounded native Event Log scan exhausted")
}

func TestNativeRegisteredSourceResourcesAndSeverityRoundTrip(t *testing.T) {
	if os.Getenv("ADBIND_EVENTLOG_TEST") != "1" {
		t.Skip("explicit temporary Event Log registration consent required")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("temporary Event Log source qualification requires elevation")
	}
	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	source := "adbind-w12-" + hex.EncodeToString(id[:])
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, sinkErr := NewEventLogSink(EventLogOptions{Source: source}); sinkErr == nil {
		t.Fatal("missing source was silently registered")
	}
	if installErr := InstallEventLogSource(source, executable); installErr != nil {
		t.Fatal(installErr)
	}
	defer func() {
		if removeErr := RemoveEventLogSource(source); removeErr != nil {
			t.Error("temporary source cleanup failed", removeErr)
		}
	}()
	if reinstallErr := InstallEventLogSource(source, executable); reinstallErr != nil {
		t.Fatal("owned source install not idempotent", reinstallErr)
	}
	info, err := InspectEventLogSource(source)
	if err != nil || info.Source != source || info.Channel != EventLogChannel || len(info.EventIDs) != 4 ||
		info.CapacityBytes == 0 || info.OverwritePolicy == "" || info.SchemaVersion != 1 {
		t.Fatal("source/provider/policy metadata incomplete", info, err)
	}
	sink, err := NewEventLogSink(EventLogOptions{Source: source})
	if err != nil {
		t.Fatal(err)
	}
	defer closeLoggingFixture(t, sink)
	for severity := SevEmerg; severity <= SevDebug; severity++ {
		record, encodeErr := EncodeEvent(Event{
			ID: EventLegacy + uint32(severity)%4, Severity: severity, Component: "native-qualification",
			CorrelationID: source, Instance: "temporary-native-test", Generation: 12, Message: strings.Repeat("a", MaxEventBytes),
		})
		if encodeErr != nil {
			t.Fatal(encodeErr)
		}
		if writeErr := sink.Write(context.Background(), record); writeErr != nil {
			t.Fatal("ReportEvent failed", severity, writeErr)
		}
	}
	if closeErr := sink.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		events, scanErr := nativeSourceEvents(source)
		if scanErr != nil {
			t.Fatal(scanErr)
		}
		if len(events) == 8 {
			for _, event := range events {
				if event.CorrelationID != source || event.Generation != 12 || !event.Truncated || event.OriginalBytes != MaxEventBytes {
					t.Fatal("native shared event metadata lost", event)
				}
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("native Event Log entries did not become readable", len(events))
		}
		time.Sleep(20 * time.Millisecond)
	}
	// All policy operations are reads. Source registration must not change the
	// shared Application capacity/overwrite policy.
	after, err := InspectEventLogSource(source)
	if err != nil || after.CapacityBytes != info.CapacityBytes || after.RetentionSeconds != info.RetentionSeconds {
		t.Fatal("source operations modified channel retention", after, err)
	}
}

func TestNativeRegistrationRefusesUnownedSource(t *testing.T) {
	if os.Getenv("ADBIND_EVENTLOG_TEST") != "1" {
		t.Skip("explicit temporary Event Log registration consent required")
	}
	source := "adbind-w12-unowned-" + strings.ReplaceAll(time.Now().UTC().Format("150405.000000000"), ".", "")
	key, existed, err := registry.CreateKey(registry.LOCAL_MACHINE, sourceKey(source), registry.SET_VALUE)
	if err != nil || existed {
		t.Fatal("create isolated unowned test source", err)
	}
	defer func() {
		if deleteErr := registry.DeleteKey(registry.LOCAL_MACHINE, sourceKey(source)); deleteErr != nil {
			t.Error(deleteErr)
		}
	}()
	if closeErr := key.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	if err := InstallEventLogSource(source, executable); err == nil {
		t.Fatal("unowned source overwritten")
	}

	if err := RemoveEventLogSource(source); err == nil {
		t.Fatal("unowned source removed")
	}
}

func TestNativeMessageResourcesWithoutRegistration(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateEventLogMessageFile(executable); err != nil {
		t.Fatal("native provider resource loading failed", err)
	}
}
