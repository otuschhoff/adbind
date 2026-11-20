package dns

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/internal/dnswire"
)

type emptyCacheHit struct{}

func (emptyCacheHit) Now() time.Time { return time.Time{} }

//nolint:ireturn // The fake must implement dnswire.QuestionCache.
func (hit emptyCacheHit) BeginQuestion(context.Context, uint64, dnsmessage.Question) dnswire.CachedQuestion {
	return hit
}

func (emptyCacheHit) Get() (*dnsmessage.Message, bool) { return nil, true }

func (emptyCacheHit) Put(*dnsmessage.Message, time.Time, time.Duration) {}

func (emptyCacheHit) Failed() {}

func TestQueryRejectsEmptyCacheHit(t *testing.T) {
	t.Parallel()
	ctx := dnswire.WithQueryPolicy(t.Context(), dnswire.QueryPolicy{})
	ctx = dnswire.WithQuestionCache(ctx, emptyCacheHit{})
	client := &Client{}
	message, err := client.query(&operation{ctx: ctx}, dnsmessage.Question{})
	if message != nil || !errors.Is(err, ErrMalformed) {
		t.Fatalf("empty cache hit: got message %v, error %v; want no message and malformed error", message, err)
	}
}
