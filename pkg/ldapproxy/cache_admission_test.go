package ldapproxy

import (
	"context"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

func TestCacheColdLeaderAdmissionRefusalDoesNotSearchOrFill(t *testing.T) {
	session := &fixtureSession{dc: "dc1", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
		return successfulEntry("group"), nil
	}}
	for _, limits := range []netutil.Limits{
		{MaxWorkers: 1, MaxBytes: 64 << 20},
		{MaxWorkers: 2, MaxBytes: bufferCredit + searchCredit - 1},
	} {
		b, _, options := cachingBackend(t, session)
		work := netutil.NewWork(limits)
		if !work.Acquire(bufferCredit) {
			t.Fatal("waiter admission failed")
		}
		options.work = work
		read, err := b.cachedRead(context.Background(), backendQuery(), nil, nil, options)
		if read != nil || err == nil {
			t.Fatal("cold leader exceeded admission", read, err)
		}
		if b.Snapshot().Reads != 0 || b.CacheSnapshot().Fills != 0 || work.Admission().RejectedWork != 1 {
			t.Fatal("refused leader searched or filled", b.Snapshot(), b.CacheSnapshot(), work.Admission())
		}
		work.Release(bufferCredit)
		if err := work.Wait(); err != nil {
			t.Fatal(err)
		}
		if stats := b.CacheSnapshot(); stats.Flights != 0 || stats.Waiters != 0 {
			t.Fatal("refused leader retained waiters", stats)
		}
	}
}
