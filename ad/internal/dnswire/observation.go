package dnswire

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/otuschhoff/adbind/ad/observe"
)

type hooksKey struct{}

func WithHooks(ctx context.Context, hooks observe.Hooks) context.Context {
	return context.WithValue(ctx, hooksKey{}, hooks)
}

var observationID atomic.Uint64

func ObservationID() uint64 { return observationID.Add(1) }

type purposeKey struct{}

func WithPurpose(ctx context.Context, purpose string) context.Context {
	return context.WithValue(ctx, purposeKey{}, purpose)
}

func Purpose(ctx context.Context) string {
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

func WithAttemptCounts(ctx context.Context, counts *AttemptCounts) context.Context {
	return context.WithValue(ctx, attemptCountsKey{}, counts)
}

func noteAttempt(ctx context.Context, server string) {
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

func (counts *AttemptCounts) Snapshot() (servers, attempts int) {
	counts.mu.Lock()
	defer counts.mu.Unlock()
	return len(counts.servers), counts.attempts
}
