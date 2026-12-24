package dnswire

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/otuschhoff/adbind/ad/observe"
)

type hooksKey struct{}

// WithHooks attaches observation hooks to calls made with ctx.
func WithHooks(ctx context.Context, hooks observe.Hooks) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, hooksKey{}, hooks)
}

//nolint:gochecknoglobals // Lookup and question IDs must be unique across DNS owners in the process.
var observationID atomic.Uint64

// ObservationID returns the next process-local correlation ID for a DNS observation.
func ObservationID() uint64 { return observationID.Add(1) }

type purposeKey struct{}

// WithPurpose labels observations for calls made with ctx.
func WithPurpose(ctx context.Context, purpose string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, purposeKey{}, purpose)
}

// Purpose returns the observation label, or an empty string if none was set.
func Purpose(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	purpose, _ := ctx.Value(purposeKey{}).(string)
	return purpose
}

// AttemptCounts records dial invocations, including failing connections and
// TCP fallback. A question owns it until Race has joined all started losers.
type AttemptCounts struct {
	mu       sync.Mutex
	servers  map[string]struct{}
	attempts int
}

type attemptCountsKey struct{}

// WithAttemptCounts attaches the question's dial counters to ctx.
func WithAttemptCounts(ctx context.Context, counts *AttemptCounts) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, attemptCountsKey{}, counts)
}

func noteAttempt(ctx context.Context, server string) {
	if ctx == nil {
		return
	}
	counts, _ := ctx.Value(attemptCountsKey{}).(*AttemptCounts)
	if counts == nil {
		return
	}
	counts.mu.Lock()
	defer counts.mu.Unlock()
	if counts.servers == nil {
		counts.servers = make(map[string]struct{})
	}
	counts.servers[server] = struct{}{}
	counts.attempts++
}

// Snapshot returns the number of distinct servers and the total dial attempts.
func (counts *AttemptCounts) Snapshot() (int, int) {
	if counts == nil {
		return 0, 0
	}
	counts.mu.Lock()
	defer counts.mu.Unlock()
	return len(counts.servers), counts.attempts
}
