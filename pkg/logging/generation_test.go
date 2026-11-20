package logging

import (
	"encoding/json"
	"errors"
	"sync"
	"testing"
)

func assertGenerationRecord(t *testing.T, record Record, generation uint64, instance string) {
	t.Helper()
	var encoded Event
	if err := json.Unmarshal([]byte(record.Line), &encoded); err != nil {
		t.Fatal(err)
	}
	if record.Event.Generation != generation || encoded.Generation != generation ||
		record.Event.Instance != instance || encoded.Instance != instance {
		t.Fatalf("record and encoded metadata differ: %+v / %+v", record.Event, encoded)
	}
}

func TestLoggerGenerationPreservesQueuedAndInflightRecords(t *testing.T) {
	sink := &fixtureSink{started: make(chan struct{}), gate: make(chan struct{})}
	dispatcher, err := NewDispatcher(DispatcherOptions{Instance: "fixture-instance", Generation: 7},
		SinkSpec{Name: "fixture", Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	var release sync.Once
	t.Cleanup(func() {
		release.Do(func() { close(sink.gate) })
		closeDispatcher(t, dispatcher)
	})
	logger := &Logger{dispatcher: dispatcher}
	if err := logger.Emit(fixtureEvent(SevInfo, "in flight")); err != nil {
		t.Fatal(err)
	}
	<-sink.started
	if err := logger.Emit(fixtureEvent(SevInfo, "queued before publication")); err != nil {
		t.Fatal(err)
	}
	if err := logger.SetGeneration(8); err != nil {
		t.Fatal(err)
	}
	event := fixtureEvent(SevInfo, "queued after publication")
	event.Instance, event.Generation = "caller-instance", 999
	if err := logger.Emit(event); err != nil {
		t.Fatal(err)
	}
	worker := dispatcher.workers[0]
	worker.mu.Lock()
	queued := append([]Record(nil), worker.queue...)
	worker.mu.Unlock()
	if len(queued) != 2 {
		t.Fatal("unexpected queued records", len(queued))
	}
	assertGenerationRecord(t, queued[0], 7, "fixture-instance")
	assertGenerationRecord(t, queued[1], 8, "fixture-instance")
	if dispatcher.opts.Generation != 7 {
		t.Fatal("generation setter mutated shared immutable options")
	}
	release.Do(func() { close(sink.gate) })
	closeDispatcher(t, dispatcher)
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.records) != 3 {
		t.Fatal("publication lost an in-flight or queued record")
	}
	assertGenerationRecord(t, sink.records[0], 7, "fixture-instance")
	assertGenerationRecord(t, sink.records[1], 7, "fixture-instance")
	assertGenerationRecord(t, sink.records[2], 8, "fixture-instance")
}

func TestDispatcherGenerationConcurrentEmissionAndDiagnostics(t *testing.T) {
	sink := &fixtureSink{}
	dispatcher, err := NewDispatcher(DispatcherOptions{Instance: "fixture-instance", Generation: 1, MaxQueueEvents: 4096},
		SinkSpec{Name: "fixture", Local: true, Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	failures := make(chan error, 500)
	workers.Add(1)
	go func() {
		defer workers.Done()
		for generation := uint64(1); generation <= 100; generation++ {
			if err := dispatcher.SetGeneration(generation); err != nil {
				failures <- err
			}
		}
	}()
	for range 4 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 100 {
				if err := dispatcher.Emit(fixtureEvent(SevInfo, "concurrent event")); err != nil {
					failures <- err
				}
			}
		}()
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		for range 20 {
			dispatcher.emergencyEvent(Event{
				ID: EventSink, Severity: SevError, Component: "logging",
				Endpoint: "other", ErrorCode: "fixture_diagnostic",
			})
		}
	}()
	workers.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	if err := dispatcher.SetGeneration(999); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Emit(fixtureEvent(SevInfo, "publication complete")); err != nil {
		t.Fatal(err)
	}
	closeDispatcher(t, dispatcher)
	if err := dispatcher.SetGeneration(1000); !errors.Is(err, ErrClosed) {
		t.Fatal("closed dispatcher accepted a generation update", err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.records) != 421 {
		t.Fatal("concurrent records were lost", len(sink.records))
	}
	for _, record := range sink.records {
		generation := record.Event.Generation
		if record.Event.Message == "publication complete" {
			if generation != 999 {
				t.Fatal("post-publication event retained old generation")
			}
		} else if generation < 1 || generation > 100 {
			t.Fatal("event has an uninitialized or caller-supplied generation", generation)
		}
		assertGenerationRecord(t, record, generation, "fixture-instance")
	}
}
