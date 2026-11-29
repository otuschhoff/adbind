package logging

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// System.Diagnostics.EventLog exposes the complete classic InstanceId and native
// EntryType, and reads raw insertion strings without rendering message resources.
const readNativeSourceEvents = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$log = [System.Diagnostics.EventLog]::new($env:ADBIND_TEST_EVENT_CHANNEL)
try {
    $entries = $log.Entries
    $count = $entries.Count
    $first = [Math]::Max(0, $count - 4096)
    $found = 0
    $rows = @(for ($i = $count - 1; $i -ge $first; $i--) {
        $entry = $entries[$i]
        if ([string]::Equals($entry.Source, $env:ADBIND_TEST_EVENT_SOURCE, [StringComparison]::Ordinal)) {
            @{
                InstanceId = $entry.InstanceId
                EntryType = [int]$entry.EntryType
                ReplacementStrings = $entry.ReplacementStrings
            }
            if (++$found -eq 8) { break }
        }
    })
    if ($first -gt 0 -and $rows.Count -lt 8) {
        throw 'Bounded native Event Log scan exhausted'
    }
    Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $rows -Depth 4 -Compress
} finally {
    $log.Dispose()
}
`

const eventFixturePowerShell = `.\WindowsPowerShell\v1.0\powershell.exe`

func holdFixturePowerShell(systemDir string) (windows.Handle, error) {
	path, err := windows.UTF16PtrFromString(filepath.Join(systemDir, eventFixturePowerShell))
	if err != nil {
		return 0, fmt.Errorf("encode fixture PowerShell path: %w", err)
	}
	// Require the exact executable and reserve it against writes or deletion
	// until the child exits. Do not let exec try another file extension.
	file, err := windows.CreateFile(path, windows.GENERIC_READ, windows.FILE_SHARE_READ,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return 0, fmt.Errorf("open system PowerShell: %w", err)
	}
	return file, nil
}

func TestFixturePowerShellRequiresExactFile(t *testing.T) {
	t.Parallel()

	systemDir := t.TempDir()
	path := filepath.Join(systemDir, eventFixturePowerShell)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".cmd", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if handle, err := holdFixturePowerShell(systemDir); err == nil {
		t.Fatalf("opened alternate extension: close=%v", windows.CloseHandle(handle))
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected a missing exact executable: %v", err)
	}
}

func nativeSourceEvents(ctx context.Context, source string) (_ map[Severity]Event, resultErr error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, fmt.Errorf("locate Windows system directory: %w", err)
	}
	windowsDir, err := windows.GetWindowsDirectory()
	if err != nil {
		return nil, fmt.Errorf("locate Windows directory: %w", err)
	}
	shellDir := filepath.Join(systemDir, "WindowsPowerShell", "v1.0")
	executable, err := holdFixturePowerShell(systemDir)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := windows.CloseHandle(executable); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close system PowerShell handle: %w", closeErr))
		}
	}()
	var output, diagnostics bytes.Buffer
	cmd := exec.CommandContext(ctx, eventFixturePowerShell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", readNativeSourceEvents)
	cmd.Dir = systemDir
	cmd.Env = []string{
		"SystemRoot=" + windowsDir,
		"PSModulePath=" + filepath.Join(shellDir, "Modules"),
		"ADBIND_TEST_EVENT_CHANNEL=" + EventLogChannel,
		"ADBIND_TEST_EVENT_SOURCE=" + source,
	}
	cmd.Stdout = &output
	cmd.Stderr = &diagnostics
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("read native Event Log: %w: %s",
			errors.Join(err, ctx.Err()), strings.TrimSpace(diagnostics.String()))
	}
	return decodeNativeSourceEvents(output.Bytes())
}

type nativeLogRecord struct {
	InstanceID         uint32
	EntryType          uint16
	ReplacementStrings []string
}

func (record nativeLogRecord) event() (Event, error) {
	var event Event
	if len(record.ReplacementStrings) != 1 {
		return event, errors.New("unexpected adbind insertion-string count")
	}
	if err := json.Unmarshal([]byte(record.ReplacementStrings[0]), &event); err != nil {
		return event, fmt.Errorf("decode native Event Log insertion string: %w", err)
	}
	// Classic EVENTLOG_ERROR_TYPE, EVENTLOG_WARNING_TYPE and
	// EVENTLOG_INFORMATION_TYPE, independently of the writer's mapping.
	wantTypes := [...]uint16{1, 1, 1, 1, 2, 4, 4, 4}
	if event.Severity < SevEmerg || event.Severity > SevDebug ||
		event.ID != record.InstanceID || record.EntryType != wantTypes[event.Severity] {
		return event, errors.New("native ID/severity round-trip mismatch")
	}
	return event, nil
}

func decodeNativeSourceEvents(data []byte) (map[Severity]Event, error) {
	var records []nativeLogRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, fmt.Errorf("decode native Event Log records: %w", err)
	}
	if records == nil {
		return nil, errors.New("missing native Event Log record list")
	}
	events := make(map[Severity]Event, len(records))
	for _, record := range records {
		event, err := record.event()
		if err != nil {
			return nil, err
		}
		if _, exists := events[event.Severity]; exists {
			return nil, fmt.Errorf("duplicate native event severity: %v", event.Severity)
		}
		events[event.Severity] = event
	}
	return events, nil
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
	ids := [...]uint32{EventLegacy, EventListener, EventLoss, EventSink}
	for severity := SevEmerg; severity <= SevDebug; severity++ {
		record, encodeErr := EncodeEvent(Event{
			ID: ids[int(severity)%len(ids)], Severity: severity, Component: "native-qualification",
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
	assertNativeSourceEvents(t, source, ids)
	// All policy operations are reads. Source registration must not change the
	// shared Application capacity/overwrite policy.
	after, err := InspectEventLogSource(source)
	if err != nil || after.CapacityBytes != info.CapacityBytes || after.RetentionSeconds != info.RetentionSeconds {
		t.Fatal("source operations modified channel retention", after, err)
	}
}

func assertNativeSourceEvents(t *testing.T, source string, ids [4]uint32) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		events, scanErr := nativeSourceEvents(ctx, source)
		if scanErr != nil {
			t.Fatal(scanErr)
		}
		if len(events) == 8 {
			for _, event := range events {
				if event.ID != ids[int(event.Severity)%len(ids)] {
					t.Fatal("wrong native event ID for severity", event)
				}
				if event.CorrelationID != source || event.Generation != 12 || !event.Truncated || event.OriginalBytes != MaxEventBytes {
					t.Fatal("native shared event metadata lost", event)
				}
			}
			return
		}
		if ctx.Err() != nil {
			t.Fatal("native Event Log entries did not become readable", len(events))
		}
		time.Sleep(20 * time.Millisecond)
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
