package logging

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLegacyClosedConsoleIsNotHealthy(t *testing.T) {
	closed, err := os.CreateTemp(t.TempDir(), "closed-console")
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := closed.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	logger := &Logger{useStdout: true, legacy: legacyOutput{console: closed, emergency: &bytes.Buffer{}}}
	err = logger.Emit(Event{ID: EventLegacy, Severity: SevInfo, Component: "legacy", Message: "private failure control"})
	if !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed console error was hidden: %v", err)
	}
	health := logger.Health()
	for _, sink := range health.Sinks {
		if sink.State == "degraded" && sink.Failures == 1 && sink.Dropped == 1 {
			return
		}
	}
	t.Fatalf("lost console event reported healthy: %+v", health)
}

type legacyWriterFunc func([]byte) (int, error)

func (write legacyWriterFunc) Write(data []byte) (int, error) { return write(data) }

func legacySink(t *testing.T, logger *Logger, name string) SinkHealth {
	t.Helper()
	for _, sink := range logger.Health().Sinks {
		if sink.Name == name {
			return sink
		}
	}
	t.Fatalf("missing %s sink: %+v", name, logger.Health())
	return SinkHealth{}
}

func TestLegacyDestinationSelectionAndPresentation(t *testing.T) {
	for _, scenario := range []struct {
		name               string
		systemd, available bool
		console, journal   bool
	}{
		{"console", false, false, true, false},
		{"dual", false, true, true, true},
		{"systemd", true, true, false, true},
		{"systemd-unavailable", true, false, false, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			logger, err := newLoggerWithEnvironment(Options{Debug: true}, scenario.systemd, scenario.available)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := logger.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			}()
			if logger.dispatcher != nil {
				t.Skip("platform mandates structured logging; covered by structured platform tests")
			}
			var console, emergency bytes.Buffer
			var journal []string
			var severities []Severity
			logger.legacy.console, logger.legacy.emergency = &console, &emergency
			logger.legacy.journal = func(message string, severity Severity) error {
				journal = append(journal, message)
				severities = append(severities, severity)
				return nil
			}
			if logger.useStdout != scenario.console || logger.useJournal != scenario.journal {
				t.Fatalf("destination policy changed: %+v", logger.Health())
			}
			logger.Info("legacy text")
			logger.Warnf("warning %d", 2)
			logger.Error("failure")
			logger.Debug("debug")
			if err := logger.Emit(Event{ID: EventListener, Severity: SevInfo, Component: "listener", Message: "typed"}); err != nil {
				t.Fatal(err)
			}
			if scenario.console {
				lines := strings.Split(strings.TrimSuffix(console.String(), "\n"), "\n")
				if len(lines) != 5 || !strings.HasSuffix(lines[0], " legacy text") ||
					!strings.HasSuffix(lines[1], " warning 2") || !strings.HasSuffix(lines[2], " failure") ||
					!strings.HasSuffix(lines[3], " debug") || !strings.HasPrefix(lines[4], `{"schema_version":1,`) {
					t.Fatalf("legacy/typed presentation changed: %q", console.String())
				}
				if sink := legacySink(t, logger, "console"); sink.Written != 5 || sink.Failures != 0 || sink.State != "healthy" {
					t.Fatalf("incorrect console success health: %+v", sink)
				}
			} else if console.Len() != 0 {
				t.Fatal("journal-only mode also wrote console")
			}
			if scenario.journal {
				checkLegacyJournal(t, logger, journal, severities, scenario.console, &console)
			} else if len(journal) != 0 {
				t.Fatal("console-only mode also wrote journal")
			}
			if emergency.Len() != 0 {
				t.Fatal("healthy output emitted emergency")
			}
		})
	}
}

func checkLegacyJournal(t *testing.T, logger *Logger, journal []string, severities []Severity, consoleEnabled bool, console *bytes.Buffer) {
	t.Helper()
	if len(journal) != 5 || severities[0] != SevInfo || severities[1] != SevWarn ||
		severities[2] != SevError || severities[3] != SevDebug {
		t.Fatalf("journal severity/count changed: %v", severities)
	}
	if consoleEnabled && strings.Join(journal, "\n")+"\n" != console.String() {
		t.Fatal("dual outputs have different records")
	}
	if sink := legacySink(t, logger, "journal"); sink.Written != 5 || !sink.Local {
		t.Fatalf("incorrect journal success health: %+v", sink)
	}
}

func TestLegacyFailureRecoveryAndIndependentDestinations(t *testing.T) {
	primary := errors.New("private payload from sink")
	fallback := errors.New("private fallback detail")
	for _, scenario := range []struct {
		name                   string
		consoleErr, journalErr error
		short                  bool
		emergencyErr           error
	}{
		{name: "console", consoleErr: primary},
		{name: "short-console", short: true},
		{name: "journal", journalErr: primary},
		{name: "both", consoleErr: primary, journalErr: primary},
		{name: "fallback-fails", journalErr: primary, emergencyErr: fallback},
		{name: "fallback-short", consoleErr: primary, emergencyErr: io.ErrShortWrite},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			logger := &Logger{useStdout: true, journalEnabled: true, journalConnected: true}
			failing := true
			consoleCalls, journalCalls, emergencyCalls := 0, 0, 0
			logger.legacy.console = legacyWriterFunc(func(data []byte) (int, error) {
				consoleCalls++
				if failing {
					if scenario.consoleErr != nil {
						return 0, scenario.consoleErr
					}
					if scenario.short {
						return len(data) - 1, nil
					}
				}
				return len(data), nil
			})
			logger.legacy.journal = func(string, Severity) error {
				journalCalls++
				if failing {
					return scenario.journalErr
				}
				return nil
			}
			logger.legacy.emergency = legacyWriterFunc(func(data []byte) (int, error) {
				emergencyCalls++
				line := string(data)
				if len(data) > 128 || strings.Contains(line, "private") || !strings.Contains(line, "event=1003 sink=") {
					t.Errorf("unbounded/unsafe emergency: %q", line)
				}
				if errors.Is(scenario.emergencyErr, io.ErrShortWrite) {
					return 0, nil
				}
				return len(data), scenario.emergencyErr
			})
			first := logger.writeLegacy("private event payload", SevWarn)
			expected := primary
			if scenario.short {
				expected = io.ErrShortWrite
			}
			if !errors.Is(first, expected) || (scenario.emergencyErr != nil && !errors.Is(first, scenario.emergencyErr)) {
				t.Fatalf("lost output cause: %v", first)
			}
			second := logger.writeLegacy("private event payload", SevWarn)
			if !errors.Is(second, expected) || consoleCalls != 2 || journalCalls != 2 {
				t.Fatalf("failure short-circuited another destination or retried: %d %d %v", consoleCalls, journalCalls, second)
			}
			failedDestinations := 0
			for _, name := range []string{"console", "journal"} {
				sink := legacySink(t, logger, name)
				failed := name == "console" && (scenario.consoleErr != nil || scenario.short) ||
					name == "journal" && scenario.journalErr != nil
				if failed {
					failedDestinations++
					if sink.State != "degraded" || sink.Failures != 2 || sink.Dropped != 2 ||
						sink.Written != 0 || sink.LastErrorCode == "" {
						t.Fatalf("lost failure accounting: %+v", sink)
					}
				} else if sink.State != "healthy" || sink.Written != 2 || sink.Failures != 0 {
					t.Fatalf("healthy destination contaminated: %+v", sink)
				}
			}
			if emergencyCalls != failedDestinations || logger.Health().EmergencyDropped != uint64(failedDestinations) {
				t.Fatalf("emergency not transition bounded: calls=%d health=%+v", emergencyCalls, logger.Health())
			}
			stderr := legacySink(t, logger, "stderr")
			if scenario.emergencyErr != nil && (stderr.State != "degraded" || stderr.Failures != 1 || stderr.Dropped != 1) {
				t.Fatalf("fallback failure hidden: %+v", stderr)
			}
			failing = false
			if err := logger.writeLegacy("recovered", SevInfo); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"console", "journal"} {
				if sink := legacySink(t, logger, name); sink.State != "healthy" || sink.LastErrorCode != "" || sink.Written == 0 {
					t.Fatalf("recovery not observed: %+v", sink)
				}
			}
			// A recovered destination must report a subsequent outage again.
			failing = true
			if err := logger.writeLegacy("private event payload", SevWarn); !errors.Is(err, expected) ||
				emergencyCalls != 2*failedDestinations {
				t.Fatalf("subsequent outage suppressed: calls=%d err=%v", emergencyCalls, err)
			}
		})
	}
}

func TestLegacyWriterVoidMethodsAndPrivacy(t *testing.T) {
	var console, emergency bytes.Buffer
	logger, err := newLoggerWithEnvironment(Options{}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := logger.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if logger.dispatcher != nil {
		t.Skip("platform mandates structured logging")
	}
	logger.legacy.console, logger.legacy.emergency = &console, &emergency
	logger.Infof("password=%s", "phase14-secret")
	if strings.Contains(console.String(), "phase14-secret") {
		t.Fatal("legacy facade bypassed shared redaction")
	}
	before := legacySink(t, logger, "console").Written
	logger.Debug("disabled")
	if emitErr := logger.Emit(Event{ID: EventLegacy, Severity: SevDebug, Message: "disabled"}); emitErr != nil {
		t.Fatal(emitErr)
	}
	if sink := legacySink(t, logger, "console"); sink.Written != before {
		t.Fatal("debug filtering changed")
	}
	logger.legacy.console = legacyWriterFunc(func([]byte) (int, error) { return 0, io.ErrClosedPipe })
	logger.Warn("void facade failure")
	if sink := legacySink(t, logger, "console"); sink.Failures != 1 || sink.State != "degraded" {
		t.Fatal("void facade failure unobservable")
	}
	n, err := logger.newWriter(SevError).Write([]byte("writer failure\n"))
	if n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("writer reported complete delivery after failure: %d %v", n, err)
	}
}

func TestLegacyHealthConcurrentAndNonblockingSnapshot(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	logger := &Logger{useStdout: true, legacy: legacyOutput{
		console: legacyWriterFunc(func(data []byte) (int, error) {
			close(started)
			<-release
			return len(data), nil
		}),
	}}
	done := make(chan error, 1)
	go func() { done <- logger.writeLegacy("blocked", SevInfo) }()
	<-started
	defer func() {
		close(release)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	snapshot := make(chan LoggingHealth, 1)
	go func() { snapshot <- logger.Health() }()
	select {
	case health := <-snapshot:
		if len(health.Sinks) != 1 || health.Sinks[0].Written != 0 {
			t.Fatalf("in-flight output counted delivered: %+v", health)
		}
		health.Sinks[0].State = "modified copy"
		if legacySink(t, logger, "console").State != "healthy" {
			t.Fatal("snapshot aliases internal health")
		}
	case <-time.After(time.Second):
		t.Fatal("health blocked behind synchronous output")
	}
}

func TestLegacyConcurrentWritesAndHealth(t *testing.T) {
	var console bytes.Buffer
	logger := &Logger{useStdout: true, legacy: legacyOutput{console: &console}}
	var group sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		group.Go(func() {
			for index := 0; index < 40; index++ {
				if err := logger.writeLegacy(fmt.Sprint(index), SevInfo); err != nil {
					t.Error(err)
				}
				logger.Health()
			}
		})
	}
	group.Wait()
	if sink := legacySink(t, logger, "console"); sink.Written != 320 || sink.Failures != 0 ||
		strings.Count(console.String(), "\n") != 320 {
		t.Fatalf("concurrent output/health lost records: %+v", sink)
	}
}

func TestLegacySilentLoggerHasNoInventedHealthySink(t *testing.T) {
	logger := &Logger{}
	if err := logger.writeLegacy("disabled", SevInfo); err != nil {
		t.Fatal(err)
	}
	if health := logger.Health(); len(health.Sinks) != 0 {
		t.Fatalf("disabled output reported delivery: %+v", health)
	}
	if err := logger.CloseContext(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyStandardDescriptors(t *testing.T) {
	if os.Getenv("ADBIND_P14_STDIO_TEST") != "1" {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, executable, "-test.run=^TestLegacyStandardDescriptors$", "-test.count=1")
		command.Env = append(os.Environ(), "ADBIND_P14_STDIO_TEST=1")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("private descriptor subprocess failed: %v\n%s", err, output)
		}
		return
	}
	console, err := os.CreateTemp(t.TempDir(), "console")
	if err != nil {
		t.Fatal(err)
	}
	emergency, err := os.CreateTemp(t.TempDir(), "emergency")
	if err != nil {
		t.Fatal(errors.Join(err, console.Close()))
	}
	stdout, stderr := os.Stdout, os.Stderr
	defer func() { os.Stdout, os.Stderr = stdout, stderr }()
	os.Stdout, os.Stderr = console, emergency
	logger := &Logger{useStdout: true}
	successErr := logger.writeLegacy("actual stdout", SevInfo)
	closeConsoleErr := console.Close()
	first := logger.writeLegacy("not delivered", SevError)
	closeEmergencyErr := emergency.Close()
	// Recovery re-arms emergency reporting, then both descriptors fail.
	recovered, err := os.CreateTemp(t.TempDir(), "recovered")
	if err != nil {
		os.Stdout, os.Stderr = stdout, stderr
		t.Fatal(err)
	}
	os.Stdout = recovered
	recoveryErr := logger.writeLegacy("actual recovery", SevInfo)
	closeRecoveredErr := recovered.Close()
	both := logger.writeLegacy("not delivered either", SevError)
	os.Stdout, os.Stderr = stdout, stderr
	if successErr != nil || closeConsoleErr != nil || closeEmergencyErr != nil || recoveryErr != nil || closeRecoveredErr != nil {
		t.Fatalf("private descriptor setup/recovery failed: %v", errors.Join(successErr, closeConsoleErr, closeEmergencyErr, recoveryErr, closeRecoveredErr))
	}
	if !errors.Is(first, os.ErrClosed) || !errors.Is(both, os.ErrClosed) {
		t.Fatalf("default descriptors bypassed observation: first=%v both=%v", first, both)
	}
	contents, err := os.ReadFile(console.Name())
	if err != nil || string(contents) != "actual stdout\n" {
		t.Fatalf("stdout presentation changed: %q %v", contents, err)
	}
	contents, err = os.ReadFile(emergency.Name())
	if err != nil || !strings.Contains(string(contents), "sink=console code=file_closed") ||
		strings.Contains(string(contents), "not delivered") {
		t.Fatalf("default emergency unsafe/missing: %q %v", contents, err)
	}
	if sink := legacySink(t, logger, "stderr"); sink.Failures != 1 || sink.Written != 1 || sink.State != "degraded" {
		t.Fatalf("default stderr failure hidden: %+v", sink)
	}
}

func TestLegacyEmergencyDoesNotPreemptPrimaryDestinations(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var journalCalled bool
	logger := &Logger{useStdout: true, journalEnabled: true, journalConnected: true, legacy: legacyOutput{
		console: legacyWriterFunc(func([]byte) (int, error) { return 0, io.ErrClosedPipe }),
		journal: func(string, Severity) error {
			journalCalled = true
			return nil
		},
		emergency: legacyWriterFunc(func(data []byte) (int, error) {
			close(entered)
			<-release
			return len(data), nil
		}),
	}}
	done := make(chan error, 1)
	go func() { done <- logger.writeLegacy("safe", SevWarn) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatalf("emergency not attempted; write returned %v", <-done)
	}
	health := logger.Health()
	close(release)
	if err := <-done; !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("lost console failure", err)
	}
	if !journalCalled || len(health.Sinks) != 2 || legacySink(t, logger, "journal").Written != 1 {
		t.Fatalf("blocked emergency preempted journal delivery: %+v", health)
	}
}

func TestLegacyEmergencyFailureRecovery(t *testing.T) {
	primary := errors.New("journal unavailable")
	fallback := errors.New("stderr unavailable")
	journalFailed, stderrFailed := true, true
	logger := &Logger{journalEnabled: true, journalConnected: true, legacy: legacyOutput{
		journal: func(string, Severity) error {
			if journalFailed {
				return primary
			}
			return nil
		},
		emergency: legacyWriterFunc(func(data []byte) (int, error) {
			if stderrFailed {
				return 0, fallback
			}
			return len(data), nil
		}),
	}}
	if err := logger.writeLegacy("first", SevError); !errors.Is(err, primary) || !errors.Is(err, fallback) {
		t.Fatal("joined primary/fallback causes lost", err)
	}
	journalFailed = false
	if err := logger.writeLegacy("recovery", SevInfo); err != nil {
		t.Fatal(err)
	}
	if legacySink(t, logger, "stderr").State != "degraded" {
		t.Fatal("untried fallback prematurely declared recovered")
	}
	journalFailed, stderrFailed = true, false
	if err := logger.writeLegacy("next outage", SevError); !errors.Is(err, primary) || errors.Is(err, fallback) {
		t.Fatal("new outage causes wrong", err)
	}
	sink := legacySink(t, logger, "stderr")
	if sink.State != "healthy" || sink.Failures != 1 || sink.Dropped != 1 || sink.Written != 1 || sink.LastErrorCode != "" {
		t.Fatalf("fallback recovery lost history: %+v", sink)
	}
}

func TestLogLineShortAndFailedWrites(t *testing.T) {
	failure := errors.New("write failure")
	for _, count := range []int{0, 1, 3} {
		for _, cause := range []error{nil, failure} {
			err := writeLogLine(legacyWriterFunc(func([]byte) (int, error) { return count, cause }), "abc")
			switch {
			case cause != nil:
				if !errors.Is(err, cause) {
					t.Fatal("lost writer cause", err)
				}
			case count != 3:
				if !errors.Is(err, io.ErrShortWrite) {
					t.Fatal("short/zero write accepted", err)
				}
			case err != nil:
				t.Fatal("full write failed", err)
			}
		}
	}
}

func TestLegacyBothPrimaryCausesSurviveFallbackFailure(t *testing.T) {
	consoleErr, journalErr, stderrErr := errors.New("console"), errors.New("journal"), errors.New("stderr")
	logger := &Logger{useStdout: true, journalEnabled: true, journalConnected: true, legacy: legacyOutput{
		console:   legacyWriterFunc(func([]byte) (int, error) { return 0, consoleErr }),
		journal:   func(string, Severity) error { return journalErr },
		emergency: legacyWriterFunc(func([]byte) (int, error) { return 0, stderrErr }),
	}}
	err := logger.Emit(fixtureEvent(SevError, "all destinations fail"))
	for _, cause := range []error{consoleErr, journalErr, stderrErr} {
		if !errors.Is(err, cause) {
			t.Fatalf("lost independent destination cause %v in %v", cause, err)
		}
	}
	if sink := legacySink(t, logger, "stderr"); sink.Failures != 2 || sink.Dropped != 2 || sink.State != "degraded" {
		t.Fatalf("both fallback attempts not observed: %+v", sink)
	}
}

func TestStructuredLoggerRetainsIndependentHealthAndRecovery(t *testing.T) {
	sink := &fixtureSink{failCause: io.ErrClosedPipe}
	sink.fail.Store(1)
	dispatcher, err := NewDispatcher(DispatcherOptions{RetryMin: time.Millisecond, RetryMax: time.Millisecond},
		SinkSpec{Name: "fixture", Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	logger := &Logger{dispatcher: dispatcher, legacy: legacyOutput{
		console: legacyWriterFunc(func([]byte) (int, error) {
			t.Error("structured logger entered legacy output")
			return 0, errors.New("wrong route")
		}),
	}}
	if n, err := logger.newWriter(SevInfo).Write([]byte("legacy facade through dispatcher\n")); err != nil || n == 0 {
		t.Fatalf("structured facade admission failed: %d %v", n, err)
	}
	if err := logger.Emit(fixtureEvent(SevWarn, "typed dispatcher event")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := logger.CloseContext(ctx); err != nil {
		t.Fatal(err)
	}
	health := logger.Health()
	if !health.Closed || len(health.Sinks) != 1 || health.Sinks[0].Name != "fixture" ||
		health.Sinks[0].Failures != 1 || health.Sinks[0].Dropped != 1 || health.Sinks[0].Written != 1 ||
		health.Sinks[0].LossReported != 1 {
		t.Fatalf("structured failure/recovery accounting changed: %+v", health)
	}
	if len(logger.legacy.snapshot(false, false).Sinks) != 0 {
		t.Fatal("structured logger fabricated legacy health")
	}
}
