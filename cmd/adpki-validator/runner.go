package main

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/pki"
)

const (
	minCycleTimeout    = 30 * time.Second
	cycleTimeoutFactor = 4
)

type validatorSession interface {
	ProcessOnce(ctx context.Context) (pki.ValidationStats, error)
	Close(ctx context.Context)
}

type sessionOpener func(ctx context.Context) (validatorSession, error)

// Daemon manages the polling loop, session lifecycle, and automatic reconnect
// for the standalone AD CS SPN-to-SAN validator.
type Daemon struct {
	cfg          Config
	logger       *slog.Logger
	open         sessionOpener
	lastProgress atomic.Int64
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
		cfg:    cfg,
		logger: logger,
		open:   opener,
	}
	d.markProgress()
	return d
}

// LastProgress returns the timestamp of the most recent poll loop progression.
func (d *Daemon) LastProgress() time.Time {
	return time.Unix(0, d.lastProgress.Load())
}

func (d *Daemon) markProgress() {
	d.lastProgress.Store(time.Now().UnixNano())
}

func (d *Daemon) cycleTimeout() time.Duration {
	return max(d.cfg.CA.Timeout*cycleTimeoutFactor, minCycleTimeout)
}

// RunOnce opens a session, processes one pending-queue batch, and closes cleanly.
func (d *Daemon) RunOnce(ctx context.Context) (pki.ValidationStats, error) {
	cycleCtx, cancel := context.WithTimeout(ctx, d.cycleTimeout())
	defer cancel()

	sess, err := d.open(cycleCtx)
	if err != nil {
		return pki.ValidationStats{}, err
	}
	defer sess.Close(ctx)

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
}

// Run executes the continuous validation loop until ctx is canceled.
// Transient RPC or LDAP failures trigger a session reset and retry after poll.error_backoff.
func (d *Daemon) Run(ctx context.Context) error {
	var state stepState
	defer func() {
		if state.sess != nil {
			state.sess.Close(ctx)
		}
	}()

	d.markProgress()
	for ctx.Err() == nil {
		state = d.runStep(ctx, state)
		d.markProgress()
		if !sleepContext(ctx, state.delay) {
			return nil
		}
		d.markProgress()
	}
	return nil
}

func (d *Daemon) runStep(ctx context.Context, state stepState) stepState {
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
		next = d.executeStep(ctx, state)
	}()
	return next
}

func (d *Daemon) executeStep(ctx context.Context, state stepState) stepState {
	sess := state.sess
	connectedAt := state.connectedAt
	if sess != nil && d.cfg.Poll.TemplateRefresh > 0 && time.Since(connectedAt) >= d.cfg.Poll.TemplateRefresh {
		d.logger.Debug("refreshing validator session and template OIDs")
		sess.Close(ctx)
		sess = nil
	}

	cycleCtx, cancel := context.WithTimeout(ctx, d.cycleTimeout())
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
	return stepState{sess: sess, connectedAt: connectedAt, delay: d.cfg.Poll.Interval}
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

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
