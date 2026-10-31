package flight

import (
	"context"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
)

func TestExplicitProducerTimeoutPreservesLegacyDefault(t *testing.T) {
	for _, test := range []struct {
		name   string
		group  *Group
		budget time.Duration
	}{
		{"zero", &Group{}, Timeout},
		{"existing", New(observe.Hooks{}), Timeout},
		{"explicit", NewWithTimeout(observe.Hooks{}, 10*time.Second), 10 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err, _ := test.group.Do(t.Context(), "budget", func(ctx context.Context) (any, error) {
				deadline, ok := ctx.Deadline()
				remaining := time.Until(deadline)
				if !ok || remaining > test.budget || remaining < test.budget-time.Second {
					t.Errorf("producer deadline changed: %v, expected %v", remaining, test.budget)
				}
				return nil, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := test.group.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
}
