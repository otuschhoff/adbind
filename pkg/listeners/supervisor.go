// Package listeners validates and supervises bounded network and query listener endpoints.
package listeners

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"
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

// Allows reports whether address satisfies the endpoint's explicit or loopback client policy.
func (e Endpoint) Allows(address net.Addr) bool {
	if address == nil {
		return false
	}
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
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
	if len(endpoints) == 0 || len(endpoints) > 32 {
		return errors.New("listener supervision requires 1-32 endpoints")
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
	if e.Service == "" || len(e.Service) > 32 || !e.Address.IsValid() || e.Address.Port() == 0 ||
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
	if address == netip.MustParseAddr("255.255.255.255") {
		return fmt.Errorf("broadcast listener endpoint %d is invalid", index)
	}
	if len(e.AllowedClients) > 128 {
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

// Timer exposes the retry timer operations required by Supervisor.
type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

// Clock provides current time and retry timers for deterministic supervision.
type Clock interface {
	Now() time.Time
	NewTimer(time.Duration) Timer
}

type (
	realClock struct{}
	realTimer struct{ *time.Timer }
)

func (realClock) Now() time.Time                 { return time.Now() }
func (realClock) NewTimer(d time.Duration) Timer { return realTimer{time.NewTimer(d)} }
func (t realTimer) C() <-chan time.Time          { return t.Timer.C }

// Snapshot records the current binding and retry state of one listener endpoint.
type Snapshot struct {
	Service    string         `json:"service"`
	Address    netip.AddrPort `json:"address"`
	Transport  string         `json:"transport"`
	State      string         `json:"state"`
	RetryCount uint64         `json:"retry_count"`
	Error      string         `json:"error,omitempty"`
	ErrorCode  uint64         `json:"error_code,omitempty"`
	NextRetry  time.Time      `json:"next_retry,omitempty"`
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
	if err := Validate(endpoints); err != nil {
		return nil, err
	}
	if bind == nil {
		return nil, errors.New("listener binder is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.Clock == nil {
		opts.Clock = realClock{}
	}
	if opts.Jitter == nil {
		opts.Jitter = rand.Float64
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &Supervisor{cancel: cancel, done: make(chan struct{})}
	var wg sync.WaitGroup
	for _, e := range endpoints {
		state := "disabled"
		if e.Enabled {
			state = "binding"
		}
		s.snapshots = append(s.snapshots, Snapshot{Service: e.Service, Address: e.Address, Transport: e.Transport, State: state})
	}
	for i, e := range endpoints {
		if !e.Enabled {
			continue
		}
		e.AllowedClients = slices.Clone(e.AllowedClients)
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.run(ctx, i, e, bind, opts)
		}()
	}
	go func() { wg.Wait(); close(s.done) }()
	return s, nil
}

func retryDelay(failures uint64, jitter float64) time.Duration {
	delay := 5 * time.Second
	for i := uint64(1); i < failures && delay < 60*time.Second; i++ {
		delay *= 2
	}
	if delay > 60*time.Second {
		delay = 60 * time.Second
	}
	if jitter < 0 || jitter > 1 || jitter != jitter {
		jitter = .5
	}
	delay = time.Duration(float64(delay) * (.8 + .4*jitter))
	if delay > 60*time.Second {
		delay = 60 * time.Second
	}
	return delay
}

func (s *Supervisor) run(ctx context.Context, index int, e Endpoint, bind Binder, opts Options) {
	current := Snapshot{Service: e.Service, Address: e.Address, Transport: e.Transport}
	var lastError string
	var lastLog time.Time
	publish := func() {
		s.mu.Lock()
		s.snapshots[index] = current
		s.mu.Unlock()
	}
	emit := func(kind string) {
		if opts.Event != nil {
			opts.Event(Event{Kind: kind, Snapshot: current})
		}
	}
	recordClose := func(bound Bound) bool {
		current.State = "draining"
		publish()
		if err := bound.Close(); err != nil {
			s.mu.Lock()
			s.err = errors.Join(s.err, fmt.Errorf("%s %s drain: %w", e.Service, e.Address, err))
			s.mu.Unlock()
			current.Error = err.Error()
			current.State = "failed"
			publish()
			emit("drain_failed")
			return false
		}
		return true
	}
	defer func() {
		if current.State != "failed" {
			current.State = "stopped"
		}
		current.NextRetry = time.Time{}
		publish()
	}()
	for ctx.Err() == nil {
		current.State = "binding"
		current.NextRetry = time.Time{}
		publish()
		bound, err := bind(ctx, e)
		if err == nil && bound == nil {
			err = errors.New("binder returned no listener")
		}
		if err == nil {
			if ctx.Err() != nil {
				recordClose(bound)
				return
			}
			recovered := current.RetryCount > 0
			current.State, current.Error, current.ErrorCode, current.RetryCount = "bound", "", 0, 0
			publish()
			if recovered {
				emit("recovered")
			}
			lastError, lastLog = "", time.Time{}
			select {
			case <-ctx.Done():
				recordClose(bound)
				return
			case failure, open := <-bound.Done():
				err = failure
				if !open || err == nil {
					err = errors.New("listener stopped unexpectedly")
				}
				if !recordClose(bound) {
					return // Never create a replacement alongside undrained workers.
				}
			}
		} else if bound != nil {
			if !recordClose(bound) {
				return
			}
		}
		if ctx.Err() != nil {
			return
		}
		current.RetryCount++
		current.State, current.Error, current.ErrorCode = "retrying", err.Error(), 0
		var code syscall.Errno
		if errors.As(err, &code) {
			current.ErrorCode = uint64(code)
		}
		now := opts.Clock.Now()
		delay := retryDelay(current.RetryCount, opts.Jitter())
		current.NextRetry = now.Add(delay)
		publish()
		if lastError != current.Error || lastLog.IsZero() || now.Sub(lastLog) >= time.Minute {
			emit("bind_failed")
			lastError, lastLog = current.Error, now
		}
		timer := opts.Clock.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C():
			timer.Stop()
		}
	}
}

// Snapshot returns a consistent copy of current endpoint and aggregate readiness state.
func (s *Supervisor) Snapshot() Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	health := Health{Readiness: "unavailable", Endpoints: slices.Clone(s.snapshots)}
	enabled, bound := 0, 0
	for _, snapshot := range health.Endpoints {
		if snapshot.State != "disabled" {
			enabled++
		}
		if snapshot.State == "bound" {
			bound++
		}
	}
	if bound > 0 {
		health.Readiness = "degraded"
		if bound == enabled {
			health.Readiness = "ready"
		}
	}
	return health
}

// Close cancels endpoint supervision and waits for all bound listeners to drain.
func (s *Supervisor) Close() error {
	s.cancel()
	return s.Wait()
}

// Wait blocks until all endpoint workers stop and returns any drain errors.
func (s *Supervisor) Wait() error {
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}
