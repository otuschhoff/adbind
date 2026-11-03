package kerberos

import (
	"context"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
)

func TestCredentialOperationHonorsScopedReadBudgetAndEarlierCaller(t *testing.T) {
	lifecycle, stop := context.WithCancel(t.Context())
	defer stop()
	owner := &Credentials{lifecycle: lifecycle, changed: make(chan struct{})}
	for _, earlier := range []bool{false, true} {
		ctx := operationbudget.With(t.Context(), 30*time.Second)
		cancel := func() {}
		if earlier {
			ctx, cancel = context.WithTimeout(ctx, time.Second)
		}
		work, finish, err := owner.begin(ctx)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		deadline, ok := work.Deadline()
		remaining := time.Until(deadline)
		if !ok || !earlier && remaining <= 5*time.Second || earlier && remaining > time.Second {
			t.Error("credential stage restarted or hid the operation budget", remaining)
		}
		finish()
		cancel()
	}
}
