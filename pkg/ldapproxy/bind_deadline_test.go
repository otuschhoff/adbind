package ldapproxy

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/ldap/v3"
)

func TestWireBindTenSecondBudgetDoesNotInheritFiveSecondSearchBudget(t *testing.T) {
	server, backend := wireBindBackend(t, "race")
	server.limits.RequestTimeout = 5 * time.Second
	server.limits.IOTimeout = 5 * time.Second
	var calls atomic.Int32
	candidates := []bindCandidate{
		candidateFixture("dc1", time.Millisecond, 49, &calls),
		candidateFixture("dc2", time.Millisecond, 49, &calls),
		candidateFixture("dc3", -1, 0, &calls),
	}
	backend.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) { return candidates, 0, nil }
	client := dial(t, fixture(t, server))
	client.SetTimeout(12 * time.Second)
	start := time.Now()
	err := client.Bind("user", "fixture-only-password")
	elapsed := time.Since(start)
	if !ldap.IsErrorWithCode(err, 49) || elapsed < 10*time.Second || elapsed > 10500*time.Millisecond || calls.Load() != 3 {
		t.Fatal("Bind used the ordinary search deadline or wrong quorum", err, elapsed, calls.Load())
	}
	waitCache(t, func() bool { return backend.AuthSnapshot().Active == 0 })
	if _, err := client.Search(search("DC=example,DC=test", "(cn=*)", "cn")); !ldap.IsErrorWithCode(err, 50) {
		t.Fatal("negative password decision restored trusted-local context", err)
	}
}
