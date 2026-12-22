// Package logging routes service diagnostics to local and remote sinks,
// with bounded queues, versioned events, and per-sink health reporting.
package logging

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrQueueFull means no sink queue accepted the event.
	ErrQueueFull = errors.New("logging sink queue full")
	// ErrClosed means the dispatcher has begun shutting down.
	ErrClosed = errors.New("logging dispatcher closed")
)

// Sink must honor context deadlines where the operating system permits it.
// A noncooperative sink occupies only its single worker, never caller goroutines.
type Sink interface {
	Write(context.Context, Record) error
	Close() error
}

// SinkSpec names a sink and marks whether it can receive local emergency diagnostics.
type SinkSpec struct {
	Name  string
	Local bool
	Sink  Sink
}

// SinkDescription identifies the sink's destination and transport for health reporting.
type SinkDescription struct {
	Destination string
	Transport   string
	Plaintext   bool
}

type (
	describedSink interface{ Description() SinkDescription }
	connectedSink interface{ Connected() bool }
)

// DispatcherOptions controls event identity, per-sink queue limits, and write
// retry policy. Zero queue bounds and timings select defaults.
type DispatcherOptions struct {
	Instance       string
	Generation     uint64
	MaxQueueEvents int
	MaxQueueBytes  int64
	WriteTimeout   time.Duration
	RetryMin       time.Duration
	RetryMax       time.Duration
	RequireLocal   bool
	// Emergency runs on one separate bounded worker, never on the emitting caller.
	// It must not call back into this dispatcher.
	Emergency func(Event)
}

// SinkHealth reports one worker's queue depth, delivery and loss counters, and
// connection state when the sink exposes it.
type SinkHealth struct {
	Name          string `json:"name"`
	Local         bool   `json:"local"`
	State         string `json:"state"`
	QueueEvents   int    `json:"queue_events"`
	QueueBytes    int64  `json:"queue_bytes"`
	Written       uint64 `json:"written"`
	Dropped       uint64 `json:"dropped"`
	Failures      uint64 `json:"failures"`
	LossReported  uint64 `json:"loss_reported"`
	LastErrorCode string `json:"last_error_code"`
	Destination   string `json:"destination,omitempty"`
	Transport     string `json:"transport,omitempty"`
	Plaintext     bool   `json:"plaintext,omitempty"`
	Connected     *bool  `json:"connected,omitempty"`
}

// Health combines per-sink status with dispatcher rejection and
// emergency-drop counters.
type Health struct {
	Sinks            []SinkHealth `json:"sinks"`
	EmergencyDropped uint64       `json:"emergency_dropped"`
	Rejected         uint64       `json:"rejected"`
	Closed           bool         `json:"closed"`
}

// Dispatcher delivers events asynchronously with one bounded queue and worker
// per sink, so a slow sink does not block callers on I/O.
type Dispatcher struct {
	opts       DispatcherOptions
	generation atomic.Uint64
	workers    []*sinkWorker
	mu         sync.Mutex
	closed     bool
	rejected   uint64
	emDropped  uint64
	emClosed   bool
	emergency  chan Event
	done       chan struct{}
	cancel     context.CancelFunc
	stop       chan struct{}
}

type sinkWorker struct {
	dispatcher *Dispatcher
	spec       SinkSpec
	mu         sync.Mutex
	queue      []Record
	health     SinkHealth
	wake       chan struct{}
	done       chan struct{}
	err        error
}

const (
	sinkStateHealthy   = "healthy"
	sinkStateDegraded  = "degraded"
	logCompLogging     = "logging"
	errCodeWriteTimout = "write_timeout"

	instanceIDBytes       = 16
	maxInstanceIDLen      = 128
	defaultMaxQueueEvents = 1024
	defaultMaxQueueBytes  = 4 << 20
	defaultWriteTimeout   = 2 * time.Second
	defaultMinRetryDelay  = 100 * time.Millisecond
	defaultMaxRetryDelay  = 60 * time.Second
	maxAllowedQueueEvents = 65536
	maxAllowedQueueBytes  = 64 << 20
	maxAllowedWriteTimout = 30 * time.Second
	maxDispatcherSinks    = 8
	emergencyChanBuffer   = 16
)

func sinkErrorCode(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "write_cancelled"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return errCodeWriteTimout
	case errors.Is(err, ErrSyslogTLS):
		return "tls_failed"
	case logDiskFull(err):
		return "disk_full"
	case errors.Is(err, os.ErrPermission):
		return "permission_denied"
	case errors.Is(err, os.ErrClosed):
		return "file_closed"
	default:
		return "write_failed"
	}
}

// NewDispatcher validates queue bounds and sink names before starting workers.
// It accepts one to eight sinks and requires a local sink if opts.RequireLocal is set.
func NewDispatcher(opts DispatcherOptions, specs ...SinkSpec) (*Dispatcher, error) {
	opts = dispatcherDefaults(opts)
	if err := validateDispatcher(opts, specs); err != nil {
		return nil, err
	}
	if opts.Instance == "" {
		var id [instanceIDBytes]byte
		if _, err := rand.Read(id[:]); err != nil {
			return nil, fmt.Errorf("generate logging service instance: %w", err)
		}
		opts.Instance = hex.EncodeToString(id[:])
	}
	if len(opts.Instance) > maxInstanceIDLen || sensitiveText(opts.Instance) {
		return nil, errors.New("invalid logging service instance identifier")
	}
	return startDispatcher(opts, specs), nil
}

func dispatcherDefaults(opts DispatcherOptions) DispatcherOptions {
	if opts.MaxQueueEvents == 0 {
		opts.MaxQueueEvents = defaultMaxQueueEvents
	}
	if opts.MaxQueueBytes == 0 {
		opts.MaxQueueBytes = defaultMaxQueueBytes
	}
	if opts.WriteTimeout == 0 {
		opts.WriteTimeout = defaultWriteTimeout
	}
	if opts.RetryMin == 0 {
		opts.RetryMin = defaultMinRetryDelay
	}
	if opts.RetryMax == 0 {
		opts.RetryMax = defaultMaxRetryDelay
	}
	return opts
}

func validateDispatcher(opts DispatcherOptions, specs []SinkSpec) error {
	if opts.MaxQueueEvents < 1 || opts.MaxQueueEvents > maxAllowedQueueEvents || opts.MaxQueueBytes < MaxEventBytes || opts.MaxQueueBytes > maxAllowedQueueBytes ||
		opts.WriteTimeout < time.Millisecond || opts.WriteTimeout > maxAllowedWriteTimout || opts.RetryMin < time.Millisecond ||
		opts.RetryMax < opts.RetryMin || opts.RetryMax > defaultMaxRetryDelay || len(specs) == 0 || len(specs) > maxDispatcherSinks {
		return errors.New("invalid logging dispatcher bounds")
	}
	local, names := false, make(map[string]bool)
	for _, spec := range specs {
		if spec.Sink == nil || safeCode(spec.Name) != spec.Name || spec.Name == "" || names[spec.Name] {
			return errors.New("invalid or duplicate logging sink")
		}
		local, names[spec.Name] = local || spec.Local, true
	}
	if opts.RequireLocal && !local {
		return errors.New("logging requires a working local diagnostic sink")
	}
	return nil
}

func startDispatcher(opts DispatcherOptions, specs []SinkSpec) *Dispatcher {
	d := &Dispatcher{opts: opts, emergency: make(chan Event, emergencyChanBuffer), done: make(chan struct{}), stop: make(chan struct{})}
	d.generation.Store(opts.Generation)
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	for _, spec := range specs {
		w := &sinkWorker{
			dispatcher: d, spec: spec, wake: make(chan struct{}, 1), done: make(chan struct{}),
			health: SinkHealth{Name: spec.Name, Local: spec.Local, State: sinkStateHealthy},
		}
		if sink, ok := spec.Sink.(describedSink); ok {
			info := sink.Description()
			w.health.Destination, w.health.Transport, w.health.Plaintext = info.Destination, info.Transport, info.Plaintext
		}
		d.workers = append(d.workers, w)
		go w.run(ctx)
	}
	go func() {
		for event := range d.emergency {
			if d.opts.Emergency != nil {
				invokeEmergency(d.opts.Emergency, event)
			}
		}
	}()
	go func() {
		for _, w := range d.workers {
			<-w.done
		}
		d.mu.Lock()
		d.emClosed = true
		close(d.emergency)
		d.mu.Unlock()
		d.cancel()
		close(d.done)
	}()
	return d
}

func invokeEmergency(fn func(Event), event Event) {
	defer func() { _ = recover() }()
	fn(event)
}

func (d *Dispatcher) emergencyEvent(event Event) {
	d.mu.Lock()
	defer d.mu.Unlock()
	event.Instance, event.Generation = d.opts.Instance, d.generation.Load()
	event.SchemaVersion, event.Timestamp = 1, time.Now().UTC()
	if d.emClosed {
		return
	}
	// The channel closes only after workers exit; caller diagnostics are fenced
	// by closed below, and workers report before closing their done channel.
	if d.closed && event.ID != EventSink {
		return
	}
	if !d.closed {
		d.enqueueLocalEmergency(event)
	}
	select {
	case d.emergency <- event:
	default:
		d.emDropped++
	}
}

// enqueueLocalEmergency is called with d.mu held.
func (d *Dispatcher) enqueueLocalEmergency(event Event) {
	record, err := EncodeEvent(event)
	if err != nil {
		d.rejected++
		return
	}
	for _, w := range d.workers {
		if !w.spec.Local || w.spec.Name == event.Endpoint {
			continue
		}
		w.mu.Lock()
		healthy := w.health.State == sinkStateHealthy
		w.mu.Unlock()
		if healthy {
			w.enqueue(record)
		}
	}
}

// SetGeneration affects newly enqueued events, not records already queued or
// in flight. The service instance and immutable dispatcher policy do not change.
func (d *Dispatcher) SetGeneration(generation uint64) error {
	if d == nil || d.done == nil {
		return ErrClosed
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return ErrClosed
	}
	d.generation.Store(generation)
	return nil
}

// Emit stamps the event with the dispatcher's instance and generation and
// attempts to enqueue it for every sink. A nil result means at least one
// queue accepted it, not that any sink completed the write. If all queues
// reject the event, Emit returns ErrQueueFull.
func (d *Dispatcher) Emit(event Event) error {
	if d == nil || d.done == nil {
		return ErrClosed
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return ErrClosed
	}
	event.Instance, event.Generation = d.opts.Instance, d.generation.Load()
	record, err := EncodeEvent(event)
	if err != nil {
		d.rejected++
		d.mu.Unlock()
		d.emergencyEvent(Event{ID: EventSink, Severity: SevError, Component: logCompLogging, ErrorCode: "invalid_event"})
		return err
	}
	defer d.mu.Unlock()
	accepted := false
	for _, w := range d.workers {
		accepted = w.enqueue(record) || accepted
	}
	if !accepted {
		return ErrQueueFull
	}
	return nil
}

func (w *sinkWorker) enqueue(record Record) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	opts := w.dispatcher.opts
	before := w.health.Dropped
	size := int64(len(record.Line))
	accepted := false
	for len(w.queue) >= opts.MaxQueueEvents || w.health.QueueBytes+size > opts.MaxQueueBytes {
		victim := leastUrgent(w.queue, record.Event.Severity)
		if victim < 0 {
			break
		}
		w.health.QueueBytes -= int64(len(w.queue[victim].Line))
		copy(w.queue[victim:], w.queue[victim+1:])
		w.queue[len(w.queue)-1] = Record{}
		w.queue = w.queue[:len(w.queue)-1]
		w.health.Dropped++
	}
	if len(w.queue) < opts.MaxQueueEvents && w.health.QueueBytes+size <= opts.MaxQueueBytes {
		w.queue = append(w.queue, record)
		w.health.QueueBytes += size
		accepted = true
		select {
		case w.wake <- struct{}{}:
		default:
		}
	} else {
		w.health.Dropped++
	}
	w.health.QueueEvents = len(w.queue)
	if w.health.Dropped != before {
		w.health.State, w.health.LastErrorCode = sinkStateDegraded, "queue_full"
	}
	return accepted
}

func leastUrgent(queue []Record, incoming Severity) int {
	victim := -1
	for i, candidate := range queue {
		if candidate.Event.Severity > incoming {
			victim, incoming = i, candidate.Event.Severity
		}
	}
	return victim
}

// Snapshot copies the current dispatcher and worker health without flushing queues.
func (d *Dispatcher) Snapshot() Health {
	if d == nil {
		return Health{Closed: true}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	health := Health{
		Sinks:            make([]SinkHealth, 0, len(d.workers)),
		Closed:           d.closed,
		EmergencyDropped: d.emDropped,
		Rejected:         d.rejected,
	}
	for _, w := range d.workers {
		w.mu.Lock()
		state := w.health
		if sink, ok := w.spec.Sink.(connectedSink); ok {
			connected := sink.Connected()
			state.Connected = &connected
		}
		health.Sinks = append(health.Sinks, state)
		w.mu.Unlock()
	}
	return health
}

// Close drains within the caller's process budget. An uninterruptible OS write
// retains its one worker and owned handles until it returns, not per-event tasks.
func (d *Dispatcher) Close(ctx context.Context) error {
	if d == nil || d.done == nil {
		return nil
	}
	if ctx == nil {
		return errors.New("logging dispatcher close requires context")
	}
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.stop)
		for _, w := range d.workers {
			select {
			case w.wake <- struct{}{}:
			default:
			}
		}
	}
	d.mu.Unlock()
	select {
	case <-d.done:
		return d.workerCloseErrors()
	default:
	}
	select {
	case <-d.done:
		return d.workerCloseErrors()
	case <-ctx.Done():
		d.cancel()
		d.markDrainTimeout()
		return fmt.Errorf("drain logging dispatcher: %w", ctx.Err())
	}
}

func (d *Dispatcher) workerCloseErrors() error {
	var err error
	for _, w := range d.workers {
		err = errors.Join(err, w.err)
	}
	return err
}

func (d *Dispatcher) markDrainTimeout() {
	for _, w := range d.workers {
		w.mu.Lock()
		if w.health.State != "closed" {
			w.health.State, w.health.LastErrorCode = sinkStateDegraded, "drain_timeout"
		}
		w.mu.Unlock()
	}
}

func (w *sinkWorker) write(ctx context.Context, record Record) (writeErr error) {
	ctx, cancel := context.WithTimeout(ctx, w.dispatcher.opts.WriteTimeout)
	defer cancel()
	timerDone := make(chan struct{})
	timer := time.AfterFunc(w.dispatcher.opts.WriteTimeout, func() {
		w.mu.Lock()
		w.health.State, w.health.LastErrorCode = sinkStateDegraded, errCodeWriteTimout
		w.mu.Unlock()
		w.dispatcher.emergencyEvent(Event{ID: EventSink, Severity: SevError, Component: logCompLogging, Endpoint: w.spec.Name, ErrorCode: errCodeWriteTimout})
		close(timerDone)
	})
	defer func() {
		if recovered := recover(); recovered != nil {
			if !timer.Stop() {
				<-timerDone
			}
			writeErr = fmt.Errorf("logging sink %s panicked: %v", w.spec.Name, recovered)
		}
	}()
	err := w.spec.Sink.Write(ctx, record)
	if !timer.Stop() {
		<-timerDone
	}
	if err != nil {
		return fmt.Errorf("write log record to sink %s: %w", w.spec.Name, err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("complete logging sink write: %w", err)
	}
	return nil
}

func (w *sinkWorker) run(ctx context.Context) {
	defer close(w.done)
	defer w.closeSink()
	backoff := w.dispatcher.opts.RetryMin
	for {
		w.mu.Lock()
		if ctx.Err() != nil {
			w.health.Dropped += uint64(len(w.queue))
			w.queue = nil
			w.health.QueueEvents, w.health.QueueBytes = 0, 0
			w.mu.Unlock()
			return
		}
		if len(w.queue) == 0 {
			// Check stop while holding the lock, so the empty queue and
			// the decision to exit are observed together.
			select {
			case <-w.dispatcher.stop:
				w.mu.Unlock()
				return
			default:
			}
			w.mu.Unlock()
			w.waitForWork(ctx)
			continue
		}
		record := w.queue[0]
		if len(w.queue) == 1 {
			w.queue[0] = Record{}
			w.queue = w.queue[:0]
		} else {
			copy(w.queue, w.queue[1:])
			w.queue[len(w.queue)-1] = Record{}
			w.queue = w.queue[:len(w.queue)-1]
		}
		w.health.QueueEvents = len(w.queue)
		w.health.QueueBytes -= int64(len(record.Line))
		lost := w.health.Dropped - w.health.LossReported
		w.mu.Unlock()
		err := w.deliver(ctx, record, lost)
		w.recordDelivery(err)
		if err == nil {
			backoff = w.dispatcher.opts.RetryMin
			continue
		}
		w.retryDelay(ctx, backoff, err)
		backoff = min(backoff*2, w.dispatcher.opts.RetryMax)
	}
}

func (w *sinkWorker) waitForWork(ctx context.Context) {
	select {
	case <-w.dispatcher.stop:
	case <-w.wake:
	case <-ctx.Done():
	}
}

func (w *sinkWorker) retryDelay(ctx context.Context, backoff time.Duration, err error) {
	w.dispatcher.emergencyEvent(Event{ID: EventSink, Severity: SevError, Component: logCompLogging, Endpoint: w.spec.Name, ErrorCode: sinkErrorCode(err)})
	timer := time.NewTimer(backoff)
	select {
	case <-timer.C:
	case <-w.dispatcher.stop:
	case <-ctx.Done():
	}
	timer.Stop()
}

func (w *sinkWorker) closeSink() {
	err := closeSinkSafe(w.spec.Name, w.spec.Sink)
	w.mu.Lock()
	w.err = err
	w.health.State = "closed"
	if err != nil {
		w.health.LastErrorCode = "close_failed"
		w.health.Failures++
	}
	w.mu.Unlock()
	if err != nil {
		w.dispatcher.emergencyEvent(Event{ID: EventSink, Severity: SevError, Component: logCompLogging, Endpoint: w.spec.Name, ErrorCode: "close_failed"})
	}
}

func closeSinkSafe(name string, sink Sink) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("logging sink %s close panicked: %v", name, recovered)
		}
	}()
	if closeErr := sink.Close(); closeErr != nil {
		return fmt.Errorf("close logging sink %s: %w", name, closeErr)
	}
	return nil
}

func (w *sinkWorker) deliver(ctx context.Context, record Record, lost uint64) error {
	if lost == 0 {
		return w.write(ctx, record)
	}
	summary, err := EncodeEvent(Event{
		ID: EventLoss, Severity: SevWarn, Component: "logging", Endpoint: w.spec.Name,
		Instance: w.dispatcher.opts.Instance, Generation: w.dispatcher.generation.Load(), Dropped: lost, Message: "logging events lost",
	})
	if err != nil {
		return err
	}
	if err := w.write(ctx, summary); err != nil {
		return err
	}
	w.mu.Lock()
	w.health.LossReported += lost
	w.mu.Unlock()
	return w.write(ctx, record)
}

func (w *sinkWorker) recordDelivery(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil {
		w.health.Failures++
		w.health.Dropped++
		w.health.State, w.health.LastErrorCode = "degraded", sinkErrorCode(err)
		return
	}
	w.health.Written++
	if w.health.Dropped == w.health.LossReported {
		w.health.State, w.health.LastErrorCode = "healthy", ""
	}
}
