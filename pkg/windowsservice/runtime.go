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

func normalize(opts Options) (Options, error) {
	if opts.Name == "" {
		opts.Name = "adbind"
	}
	if err := validName(opts.Name); err != nil {
		return opts, err
	}
	if opts.StartTimeout == 0 {
		opts.StartTimeout = 10 * time.Second
	}
	if opts.ShutdownTimeout == 0 {
		opts.ShutdownTimeout = 10 * time.Second
	}
	if opts.StartTimeout < time.Millisecond || opts.StartTimeout > 30*time.Second ||
		opts.ShutdownTimeout < time.Millisecond || opts.ShutdownTimeout > 30*time.Second || len(opts.ReaderSIDs) > 16 {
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

func (r *runtimeOwner) diagnostic(code string) {
	logger := r.opts.Logger
	if logger == nil {
		r.mu.Lock()
		if owner, ok := r.engine.(interface{ DiagnosticLogger() *logging.Logger }); ok {
			logger = owner.DiagnosticLogger()
		}
		r.mu.Unlock()
	}
	diagnosticTo(logger, code)
}

func (r *runtimeOwner) fail(err error) {
	r.mu.Lock()
	r.failure = errors.Join(r.failure, err)
	r.mu.Unlock()
	r.cancel()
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
	var id [16]byte
	if _, randomErr := rand.Read(id[:]); randomErr != nil {
		return fmt.Errorf("generate service instance identity: %w", randomErr)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r := &runtimeOwner{opts: opts, phase: "starting", instance: hex.EncodeToString(id[:]), cancel: cancel}
	ctx = context.WithValue(ctx, instanceContextKey{}, r.instance)
	publish := func(phase string) {
		r.mu.Lock()
		r.phase = phase
		r.mu.Unlock()
		if changed != nil {
			changed(phase)
		}
	}
	publish("starting")
	resources, err := open(r)
	if err != nil {
		return err
	}
	type prepared struct {
		engine Engine
		err    error
	}
	started := make(chan prepared, 1)
	go func() {
		engine, createEngineErr := factory(ctx)
		if engine == nil && createEngineErr == nil {
			createEngineErr = errors.New("engine factory returned no owner")
		}
		started <- prepared{engine, createEngineErr}
	}()
	startTimer := time.NewTimer(opts.StartTimeout)
	defer startTimer.Stop()
	var result prepared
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
		// Keep state/control ownership until a late factory has relinquished
		// its resources; never permit a duplicate to overlap surviving work.
		if result.err != nil {
			return errors.Join(err, resources.Close())
		}
		go func() {
			late := <-started
			if late.engine != nil {
				drain, stop := context.WithTimeout(context.WithoutCancel(ctx), opts.ShutdownTimeout)
				defer stop()
				if closeEngineErr := late.engine.Close(drain); closeEngineErr != nil {
					r.diagnostic("late_start_drain_failed")
					return
				}
			}
			if closeResourcesErr := resources.Close(); closeResourcesErr != nil {
				r.diagnostic("late_start_release_failed")
			}
		}()
		return err
	}
	r.mu.Lock()
	r.engine = result.engine
	r.mu.Unlock()
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		publish("running")
		select {
		case <-ctx.Done():
		case terminal, ok := <-result.engine.Done():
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
	publish("stopping")
	cancel()
	r.mu.Lock()
	err = errors.Join(err, r.failure)
	r.mu.Unlock()
	drain, stop := context.WithTimeout(context.Background(), opts.ShutdownTimeout)
	defer stop()
	closed := make(chan error, 1)
	go func() {
		closeErr := result.engine.Close(drain)
		if closeErr == nil {
			closeErr = resources.Close()
			publish("stopped")
		} else {
			r.diagnostic("engine_drain_failed")
		}
		closed <- closeErr
	}()
	select {
	case closeErr := <-closed:
		return errors.Join(err, closeErr)
	case <-drain.Done():
		return errors.Join(err, drain.Err())
	}
}
