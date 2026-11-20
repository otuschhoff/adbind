package winbindquery

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
)

const (
	fixtureSID  = querytest.SID
	fixtureGUID = querytest.GUID
)

type fixtureBackend = querytest.Backend

func newFixture(t *testing.T) (*identityquery.Service, *fixtureBackend) {
	t.Helper()
	return querytest.New(t)
}

func fixtureBorrow(service *identityquery.Service) identityquery.Borrow {
	return querytest.Borrow(service)
}

func nativeBorrowCounter(responder *Responder) *atomic.Int64 {
	borrow := responder.borrow
	calls := new(atomic.Int64)
	responder.borrow = func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		calls.Add(1)
		return borrow(ctx, read)
	}
	return calls
}
