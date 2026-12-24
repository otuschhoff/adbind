package dnswire

import (
	"context"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// QuestionCache is a private dependency-inversion boundary. The query engine
// knows no answer store; only composed discovery supplies an implementation.
type QuestionCache interface {
	Now() time.Time
	BeginQuestion(context.Context, uint64, dnsmessage.Question) CachedQuestion
}

// CachedQuestion tracks one cache lookup and its eventual result.
type CachedQuestion interface {
	Get() (*dnsmessage.Message, bool)
	Put(*dnsmessage.Message, time.Time, time.Duration)
	Failed()
}

type questionCacheKey struct{}

// QuestionCacheBinding carries the optional cache for a composed lookup.
type QuestionCacheBinding struct {
	Cache QuestionCache
}

// WithQuestionCache attaches a discovery cache without changing public DNS defaults.
func WithQuestionCache(ctx context.Context, cache QuestionCache) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, questionCacheKey{}, QuestionCacheBinding{Cache: cache})
}

// QuestionCacheFrom returns an empty binding when no cache was attached.
func QuestionCacheFrom(ctx context.Context) QuestionCacheBinding {
	if ctx == nil {
		return QuestionCacheBinding{}
	}
	binding, _ := ctx.Value(questionCacheKey{}).(QuestionCacheBinding)
	return binding
}
