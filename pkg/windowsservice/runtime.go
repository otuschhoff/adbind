package windowsservice

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// Engine operations must honor cancellation and permit concurrent Snapshot.
// An uncooperative operation retains its one owner until it eventually returns.
type Engine interface {
	Snapshot() Report
	Done() <-chan error
	Close(context.Context) error
}

// Factory creates one engine owned by a single service lifecycle.
type Factory func(context.Context) (Engine, error)

type instanceContextKey struct{}

// Options configures service identity, lifecycle timeouts, access, and diagnostics.
type Options struct {
	Name            string
	StateDirectory  string
	ReaderSIDs      []string
	StartTimeout    time.Duration
	ShutdownTimeout time.Duration
	Logger          *logging.Logger
}

const (
	defaultServiceTimeout = 10 * time.Second
	maxServiceTimeout     = 30 * time.Second
	maxReaderSIDs         = 16
	instanceIDBytes       = 16

	phaseStarting = "starting"
	phaseRunning  = "running"
	phaseStopping = "stopping"
	phaseStopped  = "stopped"
)

func normalize(opts Options) (Options, error) {
	if opts.Name == "" {
		opts.Name = "adbind"
	}
	if err := validName(opts.Name); err != nil {
		return opts, err
	}
	if opts.StartTimeout == 0 {
		opts.StartTimeout = defaultServiceTimeout
	}
	if opts.ShutdownTimeout == 0 {
		opts.ShutdownTimeout = defaultServiceTimeout
	}
	if opts.StartTimeout < time.Millisecond || opts.StartTimeout > maxServiceTimeout ||
		opts.ShutdownTimeout < time.Millisecond || opts.ShutdownTimeout > maxServiceTimeout || len(opts.ReaderSIDs) > maxReaderSIDs {
		return opts, errors.New("service lifecycle limits exceed supported bounds")
	}
	opts.ReaderSIDs = append([]string(nil), opts.ReaderSIDs...)
	return opts, nil
}

type runtimeOwner struct {
	mu       sync.Mutex
	opts     Options
	instance string
	phase    string
	engine   Engine
	cancel   context.CancelFunc
	failure  error
}

type preparedEngine struct {
	engine Engine
	err    error
}

func (r *runtimeOwner) diagnostic(code string) {
	logger := r.opts.Logger
	r.mu.Lock()
	if owner, ok := r.engine.(interface{ DiagnosticLogger() *logging.Logger }); ok {
		logger = owner.DiagnosticLogger()
	}
	r.mu.Unlock()
	diagnosticTo(logger, code)
}

func (r *runtimeOwner) snapshot() Status {
	r.mu.Lock()
	engine, phase := r.engine, r.phase
	r.mu.Unlock()
	report := Report{}
	if engine != nil {
		report = engine.Snapshot()
	}
	return makeStatus(r.opts.Name, r.instance, phase, report)
}

type acquire func(*runtimeOwner) (io.Closer, error)

func run(ctx context.Context, opts Options, factory Factory, open acquire, changed func(string)) error {
	if ctx == nil {
		return errors.New("service lifecycle requires a context")
	}
	opts, err := normalize(opts)
	if err != nil {
		return err
	}
	if factory == nil || open == nil {
		return errors.New("service lifecycle requires an engine factory and platform owner")
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return fmt.Errorf("before starting service runtime: %w", contextErr)
	}
	var id [instanceIDBytes]byte
	if _, randomErr := rand.Read(id[:]); randomErr != nil {
		return fmt.Errorf("generate service instance identity: %w", randomErr)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r := &runtimeOwner{opts: opts, phase: phaseStarting, instance: hex.EncodeToString(id[:]), cancel: cancel}
	ctx = context.WithValue(ctx, instanceContextKey{}, r.instance)
	publish := func(phase string) {
		r.mu.Lock()
		r.phase = phase
		r.mu.Unlock()
		if changed != nil {
			changed(phase)
		}
	}
	publish(phaseStarting)
	resources, err := open(r)
	if err != nil {
		return err
	}
	started := startEngine(ctx, factory)
	startTimer := time.NewTimer(opts.StartTimeout)
	defer startTimer.Stop()
	var result preparedEngine
	select {
	case result = <-started:
		err = result.err
	case <-startTimer.C:
		err = context.DeadlineExceeded
	case <-ctx.Done():
		err = fmt.Errorf("wait for service engine startup: %w", ctx.Err())
	}
	if err != nil && result.engine == nil {
		cancel()
		if result.err != nil {
			return errors.Join(err, resources.Close())
		}
		go r.drainLateStart(ctx, started, resources.Close)
		return err
	}
	return r.serveEngine(ctx, result.engine, err, publish, resources.Close)
}

func startEngine(ctx context.Context, factory Factory) <-chan preparedEngine {
	started := make(chan preparedEngine, 1)
	go func() {
		var result preparedEngine
		defer func() {
			if recovered := recover(); recovered != nil {
				result = preparedEngine{err: fmt.Errorf("panic in service engine factory: %v", recovered)}
			}
			started <- result
		}()
		engine, err := factory(ctx)
		if engine == nil && err == nil {
			err = errors.New("engine factory returned no owner")
		}
		result = preparedEngine{engine: engine, err: err}
	}()
	return started
}

// Keep platform ownership until the late factory relinquishes its resources.
func (r *runtimeOwner) drainLateStart(ctx context.Context, started <-chan preparedEngine, release func() error) {
	defer func() {
		if recover() != nil {
			r.diagnostic("late_start_drain_panicked")
		}
	}()
	late := <-started
	if late.engine != nil {
		drain, stop := context.WithTimeout(context.WithoutCancel(ctx), r.opts.ShutdownTimeout)
		defer stop()
		if err := closeEngineSafe(drain, late.engine); err != nil {
			r.diagnostic("late_start_drain_failed")
			return
		}
	}
	if err := release(); err != nil {
		r.diagnostic("late_start_release_failed")
	}
}

func closeEngineSafe(ctx context.Context, engine Engine) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("service engine close panicked: %v", recovered)
		}
	}()
	return engine.Close(ctx) //nolint:wrapcheck // Preserve engine close error for caller diagnostics.
}

func (r *runtimeOwner) serveEngine(ctx context.Context, engine Engine, err error, publish func(string), release func() error) error {
	r.mu.Lock()
	r.engine = engine
	r.mu.Unlock()
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		publish(phaseRunning)
		select {
		case <-ctx.Done():
		case terminal, ok := <-engine.Done():
			switch {
			case ctx.Err() != nil:
				err = nil
			case !ok || terminal == nil:
				err = errors.New("engine exited unexpectedly")
			default:
				err = terminal
			}
		}
	}
	publish(phaseStopping)
	r.cancel()
	r.mu.Lock()
	err = errors.Join(err, r.failure)
	r.mu.Unlock()
	return errors.Join(err, r.shutdownEngine(engine, publish, release))
}

func (r *runtimeOwner) shutdownEngine(engine Engine, publish func(string), release func() error) error {
	drain, stop := context.WithTimeout(context.Background(), r.opts.ShutdownTimeout)
	defer stop()
	closed := make(chan error, 1)
	go func() {
		var closeErr error
		defer func() {
			if recovered := recover(); recovered != nil {
				closeErr = errors.Join(closeErr, fmt.Errorf("service shutdown panicked: %v", recovered))
				r.diagnostic("engine_drain_failed")
			}
			closed <- closeErr
		}()
		closeErr = closeEngineSafe(drain, engine)
		if closeErr == nil {
			closeErr = release()
			publish(phaseStopped)
		} else {
			r.diagnostic("engine_drain_failed")
		}
	}()
	select {
	case closeErr := <-closed:
		return closeErr
	default:
	}
	select {
	case closeErr := <-closed:
		return closeErr
	case <-drain.Done():
		return drain.Err() //nolint:wrapcheck // Preserve context deadline error for service shutdown callers.
	}
}
