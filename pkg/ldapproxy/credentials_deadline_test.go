package ldapproxy

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestCredentialsTimeoutFallbackPrecedesOverallDeadline(t *testing.T) {
	// Exercise the real deadline/cleanup policy without spending its fallback
	// margin on native scheduler stalls or credential-verifier CPU time.
	synctest.Test(t, func(t *testing.T) { testCredentialsTimeoutFallbackPrecedesOverallDeadline(t) })
}

func testCredentialsTimeoutFallbackPrecedesOverallDeadline(t *testing.T) {
	b, a, clock, submissions := credentialFixture(t)
	credentialBind(t, b, a, "user", "password")
	clock.advance(time.Minute)
	b.bindCandidates = func(ctx context.Context, _ int) ([]bindCandidate, int, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) != 900*time.Millisecond {
			t.Error("live confirmation did not preserve the 100 ms fallback margin", deadline, ok)
		}
		return []bindCandidate{candidateFixture("dc1", -1, 0, submissions)}, 0, nil
	}
	release, ok := a.admit("caller")
	if !ok {
		t.Fatal("admission")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	decision := b.authenticate(ctx, a, "user", []byte("password"), release)
	if decision.code != 0 || decision.source != "cache_outage" || ctx.Err() != nil || submissions.Load() != 2 {
		t.Fatal("timeout fallback missed the overall deadline", decision.code, decision.source, ctx.Err())
	}
	finishBind(t, decision)
}
