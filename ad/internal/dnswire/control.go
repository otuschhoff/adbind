package dnswire

import (
	"context"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type controlKey struct{}

type control struct {
	budget   *Budget
	hints    *TTLHints
	reserved bool
}

// WithControl shares one private attempt owner across control lookups and
// probes. The public query API and legacy callers retain their own defaults.
func WithControl(ctx context.Context, budget *Budget, hints *TTLHints) context.Context {
	return context.WithValue(ctx, controlKey{}, control{budget, hints, true})
}

// WithBudget keeps data work on the shared owner without consuming the
// capacity reserved for topology control.
func WithBudget(ctx context.Context, budget *Budget) context.Context {
	return context.WithValue(ctx, controlKey{}, control{budget: budget})
}

// AttemptBudget selects the shared budget when one is attached to the request.
func AttemptBudget(ctx context.Context, fallback *Budget) *Budget {
	if value, ok := ctx.Value(controlKey{}).(control); ok && value.budget != nil {
		return value.budget
	}
	return fallback
}

// TTLHints retains only the minimum observed control-record lifetime, not
// names, records or answers. Even loser replies can conservatively shorten it.
type TTLHints struct {
	mu    sync.Mutex
	value time.Duration
	set   bool
}

// Minimum reports the shortest observed lifetime and whether one was recorded.
func (hints *TTLHints) Minimum() (time.Duration, bool) {
	hints.mu.Lock()
	defer hints.mu.Unlock()
	return hints.value, hints.set
}

func noteTTL(ctx context.Context, message *dnsmessage.Message) {
	value, ok := ctx.Value(controlKey{}).(control)
	if !ok || value.hints == nil {
		return
	}
	hints := value.hints
	hints.mu.Lock()
	defer hints.mu.Unlock()
	for _, section := range [][]dnsmessage.Resource{message.Answers, message.Authorities, message.Additionals} {
		for _, record := range section {
			if record.Header.Class != dnsmessage.ClassINET {
				continue
			}
			ttl := record.Header.TTL
			if soa, ok := record.Body.(*dnsmessage.SOAResource); ok {
				ttl = min(ttl, soa.MinTTL)
			}
			duration := time.Duration(ttl) * time.Second
			if !hints.set || duration < hints.value {
				hints.value, hints.set = duration, true
			}
		}
	}
}
