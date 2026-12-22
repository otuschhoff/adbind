// Package listeners validates and supervises bounded network and query listener endpoints.
package listeners

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"
)

const (
	maxEndpoints           = 32
	maxServiceNameLen      = 32
	maxAllowedClients      = 128
	initialRetryDelay      = 5 * time.Second
	maxRetryDelay          = 60 * time.Second
	bindFailureLogInterval = time.Minute
	defaultJitter          = 0.5
	jitterBase             = 0.8
	jitterSpan             = 0.4

	stateDisabled = "disabled"
	stateBinding  = "binding"
	stateBound    = "bound"
	stateRetrying = "retrying"
	stateDraining = "draining"
	stateStopped  = "stopped"
	stateFailed   = "failed"

	eventRecovered   = "recovered"
	eventBindFailed  = "bind_failed"
	eventDrainFailed = "drain_failed"

	readinessUnavailable = "unavailable"
	readinessDegraded    = "degraded"
	readinessReady       = "ready"
)

// Endpoint describes one named listener transport, address, and client policy.
type Endpoint struct {
	Service        string
	Address        netip.AddrPort
	Transport      string
	Enabled        bool
	AllowedClients []netip.Prefix
}

// Network returns the address-family-specific network name for the endpoint transport.
func (e Endpoint) Network() string {
	if e.Address.Addr().Is4() {
		return e.Transport + "4"
	}
	return e.Transport + "6"
}

func addrIP(address net.Addr) (netip.Addr, bool) {
	switch typed := address.(type) {
	case *net.TCPAddr:
		if typed == nil {
			return netip.Addr{}, false
		}
		return netip.AddrFromSlice(typed.IP)
	case *net.UDPAddr:
		if typed == nil {
			return netip.Addr{}, false
		}
		return netip.AddrFromSlice(typed.IP)
	}
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(host)
	return ip, err == nil
}

// Allows reports whether address satisfies the endpoint's explicit or loopback client policy.
func (e Endpoint) Allows(address net.Addr) bool {
	if address == nil {
		return false
	}
	ip, ok := addrIP(address)
	if !ok {
		return false
	}
	ip = ip.WithZone("").Unmap()
	if len(e.AllowedClients) == 0 {
		return e.Address.Addr().IsLoopback() && ip.IsLoopback()
	}
	for _, prefix := range e.AllowedClients {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// Validate checks endpoint bounds, transport/address combinations, client policy, and conflicts.
func Validate(endpoints []Endpoint) error {
	if len(endpoints) == 0 || len(endpoints) > maxEndpoints {
		return fmt.Errorf("listener supervision requires 1-%d endpoints", maxEndpoints)
	}
	for i, e := range endpoints {
		if err := validateEndpoint(i, e); err != nil {
			return err
		}
		if !e.Enabled {
			continue
		}
		if !e.Address.Addr().IsLoopback() && len(e.AllowedClients) == 0 {
			return fmt.Errorf("non-loopback listener %s requires allowed clients", e.Service)
		}
		for _, prior := range endpoints[:i] {
			if endpointsConflict(prior, e) {
				return fmt.Errorf("conflicting listener endpoints: %s and %s", prior.Service, e.Service)
			}
		}
	}
	return nil
}

func validateEndpoint(index int, e Endpoint) error {
	address := e.Address.Addr()
	if e.Service == "" || len(e.Service) > maxServiceNameLen || !e.Address.IsValid() || e.Address.Port() == 0 ||
		address.Is4In6() || address.Zone() != "" || address.IsMulticast() ||
		(e.Transport != "tcp" && e.Transport != "udp") {
		return fmt.Errorf("invalid listener endpoint %d", index)
	}
	for _, char := range e.Service {
		switch {
		case char >= 'a' && char <= 'z', char >= '0' && char <= '9', char == '-', char == '_':
		default:
			return fmt.Errorf("invalid listener service name %d", index)
		}
	}
	if address == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return fmt.Errorf("broadcast listener endpoint %d is invalid", index)
	}
	if len(e.AllowedClients) > maxAllowedClients {
		return fmt.Errorf("too many allowed networks for %s", e.Service)
	}
	for _, prefix := range e.AllowedClients {
		if !prefix.IsValid() || prefix.Addr().Is4In6() {
			return fmt.Errorf("invalid allowed network for %s", e.Service)
		}
	}
	return nil
}

func endpointsConflict(prior, next Endpoint) bool {
	a, b := prior.Address.Addr(), next.Address.Addr()
	return prior.Enabled && prior.Transport == next.Transport && prior.Address.Port() == next.Address.Port() &&
		a.Is4() == b.Is4() && (a == b || a.IsUnspecified() || b.IsUnspecified())
}

// Bound owns one transport. Done reports terminal listener failures (not request errors).
// Close must interrupt I/O and drain admitted work within the configured budget.
type Bound interface {
	Done() <-chan error
	Close() error
}

// Binder must honor cancellation and return only listener/bind failures.
// Configuration, credentials, and policy are validated before Start.
type Binder func(context.Context, Endpoint) (Bound, error)

// Clock provides current time and owns cancellable retry waits.
type Clock interface {
	Now() time.Time
	// Wait returns true if the delay elapsed, or false if cancellation won.
	Wait(context.Context, time.Duration) bool
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) Wait(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// Snapshot records the current binding and retry state of one listener endpoint.
type Snapshot struct {
	Service    string         `json:"service"`
	Address    netip.AddrPort `json:"address"`
	Transport  string         `json:"transport"`
	State      string         `json:"state"`
	RetryCount uint64         `json:"retry_count"`
	Error      string         `json:"error,omitempty"`
	ErrorCode  uint64         `json:"error_code,omitempty"`
	NextRetry  time.Time      `json:"next_retry,omitzero"`
}

// Health summarizes supervisor readiness and all endpoint snapshots.
type Health struct {
	Readiness string     `json:"readiness"`
	Endpoints []Snapshot `json:"endpoints"`
}

// Event announces a typed transition with the endpoint state at that point.
type Event struct {
	Kind string
	Snapshot
}

// Options supplies retry-clock behavior and non-blocking state event reporting.
type Options struct {
	Clock Clock
	// Jitter returns a value in [0,1]. Event callbacks must not block.
	Jitter func() float64
	Event  func(Event)
}

// Supervisor owns endpoint binding retries, snapshots, cancellation, and drain completion.
type Supervisor struct {
	mu        sync.Mutex
	snapshots []Snapshot
	err       error
	cancel    context.CancelFunc
	done      chan struct{}
}

// Start validates endpoints and begins supervising each enabled listener with bounded retries.
func Start(ctx context.Context, endpoints []Endpoint, bind Binder, opts Options) (*Supervisor, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := Validate(endpoints); err != nil {
		return nil, err
	}
	if bind == nil {
		return nil, errors.New("listener binder is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start listener supervisor: %w", err)
	}
	if opts.Clock == nil {
		opts.Clock = realClock{}
	}
	if opts.Jitter == nil {
		opts.Jitter = rand.Float64
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &Supervisor{
		snapshots: make([]Snapshot, 0, len(endpoints)),
		cancel:    cancel,
		done:      make(chan struct{}),
	}
	var wg sync.WaitGroup
	for _, e := range endpoints {
		state := stateDisabled
		if e.Enabled {
			state = stateBinding
		}
		s.snapshots = append(s.snapshots, Snapshot{Service: e.Service, Address: e.Address, Transport: e.Transport, State: state})
	}
	enabledCount := 0
	for i, e := range endpoints {
		if !e.Enabled {
			continue
		}
		enabledCount++
		e.AllowedClients = slices.Clone(e.AllowedClients)
		idx, ep := i, e
		wg.Go(func() {
			s.run(ctx, idx, ep, bind, opts)
		})
	}
	if enabledCount == 0 {
		cancel()
		close(s.done)
		return s, nil
	}
	go func() {
		wg.Wait()
		cancel()
		close(s.done)
	}()
	return s, nil
}

func retryDelay(failures uint64, jitter float64) time.Duration {
	delay := initialRetryDelay
	for i := uint64(1); i < failures && delay < maxRetryDelay; i++ {
		delay *= 2
	}
	delay = min(delay, maxRetryDelay)
	if jitter < 0 || jitter > 1 || math.IsNaN(jitter) {
		jitter = defaultJitter
	}
	delay = min(time.Duration(float64(delay)*(jitterBase+jitterSpan*jitter)), maxRetryDelay)
	return delay
}

//nolint:nonamedreturns // Recover a jitter callback panic.
func sampleJitter(fn func() float64) (value float64) {
	if fn == nil {
		return defaultJitter
	}
	defer func() {
		if recover() != nil {
			value = defaultJitter
		}
	}()
	return fn()
}

func (s *Supervisor) run(ctx context.Context, index int, e Endpoint, bind Binder, opts Options) {
	run := endpointRun{
		supervisor: s, index: index, opts: opts,
		current: Snapshot{Service: e.Service, Address: e.Address, Transport: e.Transport},
	}
	defer run.finish()
	defer func() {
		if recovered := recover(); recovered != nil {
			run.recordPanic(e, recovered)
		}
	}()
	run.loop(ctx, e, bind)
}

func (r *endpointRun) loop(ctx context.Context, e Endpoint, bind Binder) {
	for ctx.Err() == nil {
		r.current.State = stateBinding
		r.current.NextRetry = time.Time{}
		r.publish()
		bound, err := bind(ctx, e)
		if err == nil && bound == nil {
			err = errors.New("binder returned no listener")
		}
		if err == nil {
			result := r.serveBound(ctx, bound)
			if !result.retry {
				return
			}
			err = result.failure
		} else if bound != nil && !r.recordClose(bound) {
			return
		}
		if ctx.Err() != nil || !r.waitRetry(ctx, err) {
			return
		}
	}
}

type endpointRun struct {
	supervisor *Supervisor
	index      int
	opts       Options
	current    Snapshot
	lastError  string
	lastLog    time.Time
}

func (r *endpointRun) publish() {
	r.supervisor.mu.Lock()
	r.supervisor.snapshots[r.index] = r.current
	r.supervisor.mu.Unlock()
}

func (r *endpointRun) emit(kind string) {
	if r.opts.Event == nil {
		return
	}
	defer func() { _ = recover() }()
	r.opts.Event(Event{Kind: kind, Snapshot: r.current})
}

func (r *endpointRun) finish() {
	if r.current.State != stateFailed {
		r.current.State = stateStopped
	}
	r.current.NextRetry = time.Time{}
	r.publish()
}

func (r *endpointRun) recordPanic(e Endpoint, recovered any) {
	panicErr := fmt.Errorf("%s %s supervisor panic: %v", e.Service, e.Address, recovered)
	r.supervisor.mu.Lock()
	r.supervisor.err = errors.Join(r.supervisor.err, panicErr)
	r.supervisor.mu.Unlock()
	r.current.Error = panicErr.Error()
	r.current.State = stateFailed
	r.publish()
}

func (r *endpointRun) recordClose(bound Bound) bool {
	r.current.State = stateDraining
	r.publish()
	err := bound.Close()
	if err == nil {
		return true
	}
	r.supervisor.mu.Lock()
	r.supervisor.err = errors.Join(r.supervisor.err, fmt.Errorf("%s %s drain: %w", r.current.Service, r.current.Address, err))
	r.supervisor.mu.Unlock()
	r.current.Error = err.Error()
	r.current.State = stateFailed
	r.publish()
	r.emit(eventDrainFailed)
	return false
}

type boundResult struct {
	retry   bool
	failure error
}

func (r *endpointRun) serveBound(ctx context.Context, bound Bound) boundResult {
	if ctx.Err() != nil {
		r.recordClose(bound)
		return boundResult{}
	}
	recovered := r.current.RetryCount > 0
	r.current.State, r.current.Error, r.current.ErrorCode, r.current.RetryCount = stateBound, "", 0, 0
	r.publish()
	if recovered {
		r.emit(eventRecovered)
	}
	r.lastError, r.lastLog = "", time.Time{}
	select {
	case <-ctx.Done():
		r.recordClose(bound)
		return boundResult{}
	case failure, open := <-bound.Done():
		if !open || failure == nil {
			failure = errors.New("listener stopped unexpectedly")
		}
		if !r.recordClose(bound) {
			return boundResult{} // Never create a replacement alongside undrained workers.
		}
		return boundResult{retry: true, failure: failure}
	}
}

func (r *endpointRun) waitRetry(ctx context.Context, err error) bool {
	r.current.RetryCount++
	r.current.State, r.current.Error, r.current.ErrorCode = stateRetrying, err.Error(), 0
	if code, ok := errors.AsType[syscall.Errno](err); ok {
		r.current.ErrorCode = uint64(code)
	}
	now := r.opts.Clock.Now()
	delay := retryDelay(r.current.RetryCount, sampleJitter(r.opts.Jitter))
	r.current.NextRetry = now.Add(delay)
	r.publish()
	if r.lastError != r.current.Error || r.lastLog.IsZero() || now.Sub(r.lastLog) >= bindFailureLogInterval {
		r.emit(eventBindFailed)
		r.lastError, r.lastLog = r.current.Error, now
	}
	return r.opts.Clock.Wait(ctx, delay)
}

// Snapshot returns a consistent copy of current endpoint and aggregate readiness state.
func (s *Supervisor) Snapshot() Health {
	if s == nil {
		return Health{Readiness: readinessUnavailable}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	health := Health{Readiness: readinessUnavailable, Endpoints: slices.Clone(s.snapshots)}
	enabled, bound := 0, 0
	for _, snapshot := range health.Endpoints {
		if snapshot.State != stateDisabled {
			enabled++
		}
		if snapshot.State == stateBound {
			bound++
		}
	}
	if bound > 0 {
		health.Readiness = readinessDegraded
		if bound == enabled {
			health.Readiness = readinessReady
		}
	}
	return health
}

// Close cancels endpoint supervision and waits for all bound listeners to drain.
func (s *Supervisor) Close() error {
	if s == nil {
		return nil
	}
	if s.cancel != nil {
		s.cancel()
	}
	return s.Wait()
}

// Wait blocks until all endpoint workers stop and returns any drain errors.
func (s *Supervisor) Wait() error {
	if s == nil {
		return nil
	}
	if s.done != nil {
		<-s.done
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}
