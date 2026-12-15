package ldapproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/ldap/v3"
)

func (a *authenticator) race(ctx context.Context, password []byte, candidates []bindCandidate, release func()) bindDecision {
	return a.raceWithHooks(ctx, "identity", "CN=user", password, candidates, release, nil)
}

func authFixture(t *testing.T, mode string) *authenticator {
	t.Helper()
	a, err := newAuthenticator(nil, config.EffectiveAuth{Mode: mode})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func finishBind(t *testing.T, decision bindDecision) {
	t.Helper()
	select {
	case <-decision.cleanup:
	case <-time.After(time.Second):
		t.Fatal("loser cleanup exceeded one second")
	}
	if decision.user != nil {
		decision.user.close()
	}
}

func candidateFixture(dc string, delay time.Duration, code uint16, submitted *atomic.Int32) bindCandidate {
	return bindCandidate{dc: dc, bind: func(ctx context.Context, identity, _ string, _ []byte) (readSession, error) {
		submitted.Add(1)
		if delay < 0 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
		}
		if code != 0 {
			return nil, ldap.NewError(code, errors.New("unsafe-upstream-diagnostic"))
		}
		return &fixtureSession{dc: dc, identity: identity, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
			return successfulEntry("user-visible"), nil
		}}, nil
	}}
}

func TestAuthVotesFrozenElectorateAllSizes(t *testing.T) {
	for selected := 0; selected <= 8; selected++ {
		for negatives := 0; negatives <= selected; negatives++ {
			v := authVotes{selected: selected, completed: negatives, negatives: negatives}
			code, decided := v.decision(false)
			if decided != (selected == 0 || negatives == selected) {
				t.Fatal("pending operational votes changed negative decision", v, code, decided)
			}
			code, decided = v.decision(true)
			expected := uint16(52)
			if selected > 0 && negatives > selected/2 {
				expected = 49
			}
			if !decided || code != expected {
				t.Fatal("incorrect strict majority", v, code, expected)
			}
			v.completed = selected
			if code, done := v.decision(false); !done || code != expected {
				t.Fatal("complete mixed outcomes waited unnecessarily", v, code, done)
			}
		}
	}
}

func TestAuthFirstSuccessWithin250msAndNoPasswordRetry(t *testing.T) {
	a := authFixture(t, "race")
	var submissions atomic.Int32
	candidates := []bindCandidate{
		candidateFixture("dc1", 50*time.Millisecond, 0, &submissions),
		candidateFixture("dc2", 10*time.Millisecond, 49, &submissions),
		candidateFixture("dc3", -1, 0, &submissions),
		candidateFixture("DC1.", 0, 0, &submissions),
		candidateFixture("excluded", 0, 0, &submissions),
	}
	secret := []byte("fixture-only-password")
	var released atomic.Bool
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	decision := a.race(ctx, secret, candidates, func() { released.Store(true) })
	elapsed := time.Since(start)
	if decision.code != 0 || decision.user == nil || elapsed > 250*time.Millisecond {
		t.Fatal("fast positive was delayed", elapsed, decision.code)
	}
	finishBind(t, decision)
	if submissions.Load() != 3 || !released.Load() || a.snapshot().Selected != 3 || a.snapshot().Excluded != 2 {
		t.Fatal("duplicate/extra password attempts", submissions.Load(), a.snapshot())
	}
	for _, octet := range secret {
		if octet != 0 {
			t.Fatal("request secret survived cleanup")
		}
	}
}

func TestAuthCompleteMixedFailuresAndSingleDC(t *testing.T) {
	for _, test := range []struct {
		mode  string
		codes []uint16
		want  uint16
		calls int32
	}{
		{"single_dc", []uint16{49, 0, 0}, 49, 1},
		{"race", []uint16{49, 49, 49}, 49, 3},
		{"race", []uint16{49, 49, 52}, 49, 3},
		{"race", []uint16{49, 51, 52}, 52, 3},
		{"race", []uint16{10, 50, 53}, 52, 3},
		{"race", []uint16{49}, 49, 1},
		{"race", []uint16{52}, 52, 1},
		{"race", []uint16{49, 49}, 49, 2},
		{"race", []uint16{49, 52}, 52, 2},
		{"race", nil, 52, 0},
	} {
		t.Run(fmt.Sprint(test), func(t *testing.T) {
			a := authFixture(t, test.mode)
			var calls atomic.Int32
			var candidates []bindCandidate
			for i, code := range test.codes {
				candidates = append(candidates, candidateFixture(fmt.Sprint(i), 0, code, &calls))
			}

			start := time.Now()
			decision := a.race(context.Background(), []byte("test"), candidates, func() {})
			if decision.code != test.want || time.Since(start) > 250*time.Millisecond {
				t.Fatal(decision.code, test.want)
			}
			finishBind(t, decision)
			if calls.Load() != test.calls {
				t.Fatal("single-DC mode retried a submitted password", calls.Load())
			}
		})
	}
}

func TestBindWallClockNegativeDeadline(t *testing.T) {
	if testing.Short() {
		// The real default deadline is deliberately exercised even in short runs.
		t.Log("qualifying the specified ten-second Bind deadline")
	}
	for _, negatives := range []int{1, 2} {
		t.Run(fmt.Sprint(negatives), func(t *testing.T) {
			t.Parallel()
			a := authFixture(t, "race")
			var calls atomic.Int32
			var candidates []bindCandidate
			for i := range 3 {
				delay, code := -time.Second, uint16(0)
				if i < negatives {
					delay, code = time.Millisecond, 49
				}
				candidates = append(candidates, candidateFixture(fmt.Sprint(i), delay, code, &calls))
			}
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), a.policy.Deadline)
			defer cancel()
			decision := a.race(ctx, []byte("test"), candidates, func() {})
			elapsed := time.Since(start)
			want := uint16(52)
			if negatives == 2 {
				want = 49
			}
			if decision.code != want || elapsed < 10*time.Second || elapsed > 10500*time.Millisecond {
				t.Fatal("wrong deadline or negative quorum", decision.code, elapsed)
			}
			finishBind(t, decision)
			if calls.Load() != 3 {
				t.Fatal("attempt count changed at deadline")
			}
		})
	}
}

func TestAuthCancellationLateSuccessAndCleanupReservation(t *testing.T) {
	a := authFixture(t, "race")
	ctx, cancel := context.WithCancel(context.Background())
	started, late := make(chan struct{}), make(chan struct{})
	session := &fixtureSession{dc: "dc1", identity: "identity"}
	candidate := bindCandidate{dc: "dc1", bind: func(context.Context, string, string, []byte) (readSession, error) {
		close(started)
		<-late
		return session, nil
	}}
	release, ok := a.admit("caller")
	if !ok {
		t.Fatal("admission failed")
	}
	result := make(chan bindDecision, 1)
	go func() {
		result <- a.race(ctx, []byte("test"), []bindCandidate{candidate}, release)
	}()
	<-started
	cancel()
	decision := <-result
	if decision.user != nil || decision.code != 52 || a.snapshot().Active != 1 {
		t.Fatal("canceled authentication lost its cleanup reservation", decision, a.snapshot())
	}
	close(late)
	finishBind(t, decision)
	if session.releases.Load() != 1 || a.snapshot().Active != 0 {
		t.Fatal("late success survived cancellation")
	}
}

func TestAuthAdmissionClockLimitsAliasesAndBoundedRateState(t *testing.T) {
	a := authFixture(t, "race")
	now := time.Now()
	a.now = func() time.Time { return now }
	a.policy.MaxConcurrent = 1
	release, ok := a.admit("caller")
	if !ok {
		t.Fatal("initial caller denied")
	}
	if _, admitted := a.admit("other"); admitted {
		t.Fatal("global cap exceeded")
	}
	release()
	if _, admitted := a.admit("caller"); admitted {
		t.Fatal("caller burst exceeded one")
	}
	now = now.Add(100 * time.Millisecond)
	release, ok = a.admit("caller")
	if !ok {
		t.Fatal("caller rate did not recover")
	}
	release()
	account, ok := a.account("canonical-sid")
	if !ok {
		t.Fatal("initial account denied")
	}
	now = now.Add(time.Second)
	if _, admitted := a.account("canonical-sid"); admitted {
		t.Fatal("same account concurrently admitted through an alias")
	}
	account()
	next, ok := a.account("canonical-sid")
	if !ok {
		t.Fatal("finished account did not recover")
	}
	next()
	for id := uint16(0); len(a.rates) < authStateLimit && id < authStateLimit; id++ {
		key := [32]byte{}
		binary.LittleEndian.PutUint16(key[:], id)
		a.rates[key] = authRate{expires: now.Add(time.Minute)}
	}
	if _, admitted := a.admit("new"); admitted || len(a.rates) != authStateLimit {
		t.Fatal("rate-state bound exceeded")
	}
	now = now.Add(6 * time.Minute)
	release, ok = a.admit("new")
	if !ok || len(a.rates) != 1 {
		t.Fatal("expired rate-state did not recover")
	}
	release()
}
