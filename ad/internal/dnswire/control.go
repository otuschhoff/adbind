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
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, controlKey{}, control{budget, hints, true})
}

// WithBudget keeps data work on the shared owner without consuming the
// capacity reserved for topology control.
func WithBudget(ctx context.Context, budget *Budget) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, controlKey{}, control{budget: budget})
}

// AttemptBudget selects the shared budget when one is attached to the request.
func AttemptBudget(ctx context.Context, fallback *Budget) *Budget {
	if ctx == nil {
		return fallback
	}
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
	if hints == nil {
		return 0, false
	}
	hints.mu.Lock()
	defer hints.mu.Unlock()
	return hints.value, hints.set
}

func noteTTL(ctx context.Context, message *dnsmessage.Message) {
	if ctx == nil || message == nil {
		return
	}
	value, ok := ctx.Value(controlKey{}).(control)
	if !ok || value.hints == nil {
		return
	}
	hints := value.hints
	hints.mu.Lock()
	defer hints.mu.Unlock()
	hints.recordSectionLocked(message.Answers)
	hints.recordSectionLocked(message.Authorities)
	hints.recordSectionLocked(message.Additionals)
}

func (hints *TTLHints) recordSectionLocked(section []dnsmessage.Resource) {
	for i := range section {
		record := &section[i]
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
