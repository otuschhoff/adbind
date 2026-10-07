package ldapproxy

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

func TestSimultaneousSuccessAndFinalNegativeKeepOneWinner(t *testing.T) {
	for range 30 {
		a := authFixture(t, "race")
		gate := make(chan struct{})
		var started atomic.Int32
		winner := &fixtureSession{dc: "dc1", identity: "identity"}
		makeCandidate := func(dc string, positive bool) bindCandidate {
			return bindCandidate{dc: dc, bind: func(context.Context, string, string, []byte) (readSession, error) {
				started.Add(1)
				<-gate
				if positive {
					return winner, nil
				}
				return nil, ldap.NewError(49, errors.New("credential rejection"))
			}}
		}
		result := make(chan bindDecision, 1)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		go func() {
			result <- a.race(ctx, "identity", "CN=user", []byte("fixture"),
				[]bindCandidate{makeCandidate("dc1", true), makeCandidate("dc2", false), makeCandidate("dc3", false)}, func() {})
		}()
		waitCache(t, func() bool { return started.Load() == 3 })
		close(gate)
		decision := <-result
		if decision.code != 0 || decision.user == nil || a.snapshot().Successes != 1 || a.snapshot().Negatives != 0 {
			t.Fatal("concurrent negative decision displaced processed success", decision.code, a.snapshot())
		}
		finishBind(t, decision)
		cancel()
		if winner.releases.Load() != 1 {
			t.Fatal("winning session lost exactly-once ownership")
		}
	}
}
