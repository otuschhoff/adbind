package ldapproxy

import (
	"context"
	"testing"
	"time"
)

func TestCredentialsTimeoutFallbackPrecedesOverallDeadline(t *testing.T) {
	b, a, clock, submissions := credentialFixture(t)
	credentialBind(t, b, a, "user", "password")
	clock.advance(time.Minute)
	b.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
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
