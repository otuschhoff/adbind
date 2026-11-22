package logging

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// Writes remain synchronous and serialized by Logger.mu. Health uses its own
// lock so inspection does not wait for a blocked console or journal syscall.
type legacyOutput struct {
	console   io.Writer
	journal   func(string, Severity) error
	emergency io.Writer
	mu        sync.Mutex
	health    LoggingHealth
}

func (output *legacyOutput) sink(name string) *SinkHealth {
	for index := range output.health.Sinks {
		if output.health.Sinks[index].Name == name {
			return &output.health.Sinks[index]
		}
	}
	output.health.Sinks = append(output.health.Sinks, SinkHealth{Name: name, Local: name == "journal", State: "healthy"})
	return &output.health.Sinks[len(output.health.Sinks)-1]
}

func (output *legacyOutput) observe(name string, err error) bool {
	output.mu.Lock()
	defer output.mu.Unlock()
	sink := output.sink(name)
	if err == nil {
		sink.Written++
		sink.State, sink.LastErrorCode = "healthy", ""
		return false
	}
	report := sink.State != "degraded"
	sink.Failures++
	sink.Dropped++
	sink.State, sink.LastErrorCode = "degraded", sinkErrorCode(err)
	if !report && name != "stderr" {
		output.health.EmergencyDropped++
	}
	return report
}

func (output *legacyOutput) snapshot(console, journal bool) LoggingHealth {
	output.mu.Lock()
	defer output.mu.Unlock()
	if console {
		output.sink("console")
	}
	if journal {
		output.sink("journal")
	}
	health := output.health
	health.Sinks = append([]SinkHealth(nil), health.Sinks...)
	return health
}

func writeLogLine(writer io.Writer, line string) error {
	n, err := io.WriteString(writer, line)
	if err != nil {
		return fmt.Errorf("write legacy log line: %w", err)
	}
	if n != len(line) {
		return io.ErrShortWrite
	}
	return nil
}

func (output *legacyOutput) diagnostic(name string, err error) error {
	writer := output.emergency
	if writer == nil {
		writer = os.Stderr
	}
	// Only fixed sink names/codes, never the event or raw sink error. Report
	// once per failed destination until it recovers, without recursive logging.
	line := fmt.Sprintf("adbind logging emergency: event=%d sink=%s code=%s\n", EventSink, name, sinkErrorCode(err))
	fallbackErr := writeLogLine(writer, line)
	output.observe("stderr", fallbackErr)
	if fallbackErr != nil {
		return fmt.Errorf("legacy stderr diagnostic: %w", fallbackErr)
	}
	return nil
}

func (output *legacyOutput) write(msg string, severity Severity, console, journal bool) error {
	var result error
	type failure struct {
		name string
		err  error
	}
	var reports []failure
	observe := func(name string, err error) {
		report := output.observe(name, err)
		if err != nil {
			result = errors.Join(result, fmt.Errorf("legacy %s output: %w", name, err))
			if report {
				reports = append(reports, failure{name, err})
			}
		}
	}
	if console {
		writer := output.console
		if writer == nil {
			writer = os.Stdout
		}
		observe("console", writeLogLine(writer, msg+"\n"))
	}
	if journal {
		send := output.journal
		if send == nil {
			send = sendJournal
		}
		observe("journal", send(msg, severity))
	}
	for _, report := range reports {
		result = errors.Join(result, output.diagnostic(report.name, report.err))
	}
	return result
}
