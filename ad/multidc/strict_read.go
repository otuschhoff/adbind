package multidc

import (
	"context"
	"time"
)

// ReadOutcome records the result of reading one replica during [StrictRead].
type ReadOutcome[T any] struct {
	Replica Replica
	Value   T
	Err     error
}

// StrictRead executes read across every replica in replicas with up to workers
// concurrent goroutines and a per-replica timeout of perDC, returning one
// [ReadOutcome] per replica in input order.
func StrictRead[T any](
	ctx context.Context,
	replicas []Replica,
	workers int,
	perDC time.Duration,
	read func(context.Context, Replica) (T, error),
) []ReadOutcome[T] {
	if perDC <= 0 {
		perDC = defaultPerDC
	}
	if workers <= 0 {
		workers = 1
	}
	outcomes := make([]ReadOutcome[T], len(replicas))
	FanOut(ctx, len(replicas), workers, func(i int) {
		attempt, stop := context.WithTimeout(ctx, perDC)
		defer stop()
		val, err := read(attempt, replicas[i])
		outcomes[i] = ReadOutcome[T]{
			Replica: replicas[i],
			Value:   val,
			Err:     err,
		}
	})
	return outcomes
}
