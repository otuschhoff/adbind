package adclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"
)

const (
	replicationInitialBackoff = 100 * time.Millisecond
	replicationMaxBackoff     = time.Second
	replicationBackoffFactor  = 2
)

// IsTransientReplicationError reports whether err represents a transient Active
// Directory replication or transport condition (ResultNoSuchObject, ResultBusy,
// ResultUnavailable, or a network/per-probe timeout) that may resolve on retry.
// Context cancellation is never classified as transient.
func IsTransientReplicationError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if IsResultCode(err, ResultNoSuchObject) ||
		IsResultCode(err, ResultBusy) ||
		IsResultCode(err, ResultUnavailable) {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// WaitForReplication polls probe across every host in hosts until all hosts
// return nil or timeout/ctx expires. Transient replication errors (as
// classified by [IsTransientReplicationError]) are retried with bounded
// backoff; any non-transient error fails immediately.
//
// If timeout > 0, WaitForReplication derives a deadline child context from ctx.
// If hosts is empty, it validates inputs (including ctx.Err()) and returns nil.
func WaitForReplication(
	ctx context.Context,
	hosts []string,
	timeout time.Duration,
	probe func(context.Context, string) error,
) error {
	if ctx == nil || probe == nil {
		return errors.New("replication wait requires non-nil context and probe")
	}
	if timeout < 0 {
		return errors.New("replication wait timeout must be non-negative")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start replication wait: %w", err)
	}
	if len(hosts) == 0 {
		return nil
	}

	waitCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		waitCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	pending := slices.Clone(hosts)
	backoff := replicationInitialBackoff

	for {
		round := probeReplicationRound(waitCtx, pending, probe)
		if round.permanentErr != nil {
			return round.permanentErr
		}
		if len(round.remaining) == 0 {
			return nil
		}
		if ctxErr := waitCtx.Err(); ctxErr != nil {
			return formatReplicationTermination(ctxErr, round.lastHost, round.lastErr)
		}
		if err := waitReplicationBackoff(waitCtx, backoff, round.lastHost, round.lastErr); err != nil {
			return err
		}
		pending = round.remaining
		backoff = min(backoff*replicationBackoffFactor, replicationMaxBackoff)
	}
}

type replicationRoundResult struct {
	remaining    []string
	lastHost     string
	lastErr      error
	permanentErr error
}

func probeReplicationRound(
	ctx context.Context,
	pending []string,
	probe func(context.Context, string) error,
) replicationRoundResult {
	res := replicationRoundResult{remaining: pending[:0]}
	for _, host := range pending {
		if ctx.Err() != nil {
			res.remaining = append(res.remaining, host)
			return res
		}
		err := safeReplicationProbe(ctx, host, probe)
		if err == nil {
			continue
		}
		res.lastHost, res.lastErr = host, err
		if ctx.Err() != nil {
			res.remaining = append(res.remaining, host)
			return res
		}
		if !IsTransientReplicationError(err) {
			res.permanentErr = fmt.Errorf("replication probe %q: %w", host, err)
			return res
		}
		res.remaining = append(res.remaining, host)
	}
	return res
}

func safeReplicationProbe(ctx context.Context, host string, probe func(context.Context, string) error) (probeErr error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			probeErr = fmt.Errorf("probe panicked: %v", recovered)
		}
	}()
	return probe(ctx, host)
}

func waitReplicationBackoff(ctx context.Context, d time.Duration, lastHost string, lastErr error) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return formatReplicationTermination(ctx.Err(), lastHost, lastErr)
	case <-timer.C:
		return nil
	}
}

func formatReplicationTermination(ctxErr error, lastHost string, lastErr error) error {
	if lastErr == nil {
		return fmt.Errorf("replication wait: %w", ctxErr)
	}
	if errors.Is(ctxErr, context.Canceled) {
		return fmt.Errorf("replication wait canceled on %q (%w): %w", lastHost, lastErr, ctxErr)
	}
	return fmt.Errorf("replication wait timed out on %q (%w): %w", lastHost, lastErr, ctxErr)
}
