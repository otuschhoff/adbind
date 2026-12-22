package adpkivalidator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/pki"
)

const (
	minCycleTimeout     = 30 * time.Second
	cycleTimeoutFactor  = 4
	sessionCloseTimeout = 5 * time.Second
)

type validatorSession interface {
	ProcessOnce(ctx context.Context) (pki.ValidationStats, error)
	Close(ctx context.Context)
}

type sessionOpener func(ctx context.Context) (validatorSession, error)

type eventWatchStarter func(ctx context.Context, cfg EventWatchConfig, logger *slog.Logger, wake func()) (pushActive bool, stop func(), err error)

// Daemon manages the polling loop, event-driven wake-up, session lifecycle,
// and automatic reconnect for the standalone AD CS SPN-to-SAN validator.
type Daemon struct {
	cfg          Config
	logger       *slog.Logger
	open         sessionOpener
	startWatch   eventWatchStarter
	wakeCh       chan struct{}
	lastProgress atomic.Int64
	waiting      atomic.Bool
}

// NewDaemon constructs a Daemon using live AD/CSRA sessions.
func NewDaemon(cfg Config, logger *slog.Logger) *Daemon {
	return newDaemonWithOpener(cfg, logger, func(ctx context.Context) (validatorSession, error) {
		return openLiveSession(ctx, cfg, logger)
	})
}

func newDaemonWithOpener(cfg Config, logger *slog.Logger, opener sessionOpener) *Daemon {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	d := &Daemon{
		cfg:        cfg,
		logger:     logger,
		open:       opener,
		startWatch: startPlatformEventWatcher,
		wakeCh:     make(chan struct{}, 1),
	}
	d.lastProgress.Store(time.Now().UnixNano())
	return d
}

// Wake schedules an immediate validation cycle if the daemon is idle.
// Multiple wakes while a cycle is already pending coalesce into one.
func (d *Daemon) Wake() {
	if d == nil || d.wakeCh == nil {
		return
	}
	select {
	case d.wakeCh <- struct{}{}:
	default:
	}
}

// LastProgress returns the timestamp of the most recent poll loop progression.
// While the daemon is cleanly idle-waiting between cycles (for example during a
// 60s event-driven fallback wait), it returns time.Now() so a shorter systemd
// WatchdogSec does not kill a healthy idle daemon; an actively hung cycle still
// stalls LastProgress and triggers the watchdog.
func (d *Daemon) LastProgress() time.Time {
	if d == nil {
		return time.Time{}
	}
	if d.waiting.Load() {
		return time.Now()
	}
	return time.Unix(0, d.lastProgress.Load())
}

func closeValidatorSession(ctx context.Context, sess validatorSession) {
	if sess == nil {
		return
	}
	closeCtx, closeCancel := context.WithTimeout(context.WithoutCancel(ctx), sessionCloseTimeout)
	defer closeCancel()
	sess.Close(closeCtx)
}

// RunOnce opens a session, processes one pending-queue batch, and closes cleanly.
func (d *Daemon) RunOnce(ctx context.Context) (pki.ValidationStats, error) {
	if d == nil || d.open == nil {
		return pki.ValidationStats{}, errors.New("validator daemon is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cycleCtx, cancel := context.WithTimeout(ctx, max(d.cfg.CA.Timeout*cycleTimeoutFactor, minCycleTimeout))
	defer cancel()

	sess, err := d.open(cycleCtx)
	if err != nil {
		return pki.ValidationStats{}, err
	}
	defer closeValidatorSession(ctx, sess)

	stats, err := sess.ProcessOnce(cycleCtx)
	if err != nil {
		return stats, fmt.Errorf("process pending queue: %w", err)
	}
	d.logStats(stats)
	return stats, nil
}

type stepState struct {
	sess        validatorSession
	connectedAt time.Time
	delay       time.Duration
	allowWake   bool
}

// Run executes the continuous validation loop until ctx is canceled.
// When a platform event watcher is active (for example Windows Security Event
// 4886), idle cycles wait up to poll.fallback_interval and wake immediately on
// incoming events. Transient RPC or LDAP failures trigger a session reset and
// retry after poll.error_backoff.
func (d *Daemon) Run(ctx context.Context) error {
	if d == nil || d.open == nil {
		return errors.New("validator daemon is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	idleInterval := d.cfg.Poll.Interval
	if d.startWatch != nil {
		pushActive, stopWatch, err := d.startWatch(ctx, d.cfg.Poll.EventWatch, d.logger, d.Wake)
		if err != nil {
			return err
		}
		if stopWatch != nil {
			defer stopWatch()
		}
		if pushActive && d.cfg.Poll.FallbackInterval > 0 {
			idleInterval = d.cfg.Poll.FallbackInterval
		}
	}

	var state stepState
	defer func() { closeValidatorSession(ctx, state.sess) }()

	d.lastProgress.Store(time.Now().UnixNano())
	for ctx.Err() == nil {
		state = d.runStep(ctx, state, idleInterval)
		d.lastProgress.Store(time.Now().UnixNano())
		d.waiting.Store(true)
		cont := waitForNextCycle(ctx, d.wakeCh, state.delay, state.allowWake)
		d.waiting.Store(false)
		d.lastProgress.Store(time.Now().UnixNano())
		if !cont {
			return nil
		}
	}
	return nil
}

func (d *Daemon) runStep(ctx context.Context, state stepState, idleInterval time.Duration) stepState {
	next := stepState{delay: d.cfg.Poll.ErrorBackoff}
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				d.logger.Error("recovered panic in validation cycle; resetting session", "panic", recovered, "backoff", d.cfg.Poll.ErrorBackoff)
				if state.sess != nil {
					state.sess.Close(ctx)
				}
				next = stepState{delay: d.cfg.Poll.ErrorBackoff}
			}
		}()
		next = d.executeStep(ctx, state, idleInterval)
	}()
	return next
}

func (d *Daemon) executeStep(ctx context.Context, state stepState, idleInterval time.Duration) stepState {
	sess := state.sess
	connectedAt := state.connectedAt
	if sess != nil && d.cfg.Poll.TemplateRefresh > 0 && time.Since(connectedAt) >= d.cfg.Poll.TemplateRefresh {
		d.logger.Debug("refreshing validator session and template OIDs")
		sess.Close(ctx)
		sess = nil
	}

	cycleCtx, cancel := context.WithTimeout(ctx, max(d.cfg.CA.Timeout*cycleTimeoutFactor, minCycleTimeout))
	defer cancel()

	if sess == nil {
		opened, err := d.open(cycleCtx)
		if err != nil {
			d.logger.Error("failed to connect validator session; retrying", "err", err, "backoff", d.cfg.Poll.ErrorBackoff)
			return stepState{delay: d.cfg.Poll.ErrorBackoff}
		}
		if opened == nil {
			return stepState{delay: d.cfg.Poll.ErrorBackoff}
		}
		sess = opened
		connectedAt = time.Now()
	}

	stats, err := sess.ProcessOnce(cycleCtx)
	if err != nil {
		if ctx.Err() == nil {
			d.logger.Error("validation cycle failed; resetting session", "err", err, "backoff", d.cfg.Poll.ErrorBackoff)
		}
		sess.Close(ctx)
		return stepState{delay: d.cfg.Poll.ErrorBackoff}
	}

	d.logStats(stats)
	return stepState{sess: sess, connectedAt: connectedAt, delay: idleInterval, allowWake: true}
}

func (d *Daemon) logStats(stats pki.ValidationStats) {
	if stats.Approved > 0 || stats.Denied > 0 || stats.Errors > 0 {
		d.logger.Info("completed validation cycle",
			"scanned", stats.Scanned,
			"skipped", stats.Skipped,
			"approved", stats.Approved,
			"denied", stats.Denied,
			"errors", stats.Errors,
		)
		return
	}
	d.logger.Debug("completed idle validation cycle",
		"scanned", stats.Scanned,
		"skipped", stats.Skipped,
	)
}

func waitForNextCycle(ctx context.Context, wakeCh <-chan struct{}, d time.Duration, allowWake bool) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	var wake <-chan struct{}
	if allowWake {
		wake = wakeCh
	}
	select {
	case <-ctx.Done():
		return false
	case <-wake:
		return true
	case <-timer.C:
		return true
	}
}
