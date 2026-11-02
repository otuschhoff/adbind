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

type CachedQuestion interface {
	Get() (*dnsmessage.Message, bool)
	Put(*dnsmessage.Message, time.Time, time.Duration)
	Failed()
}

type questionCacheKey struct{}

func WithQuestionCache(ctx context.Context, cache QuestionCache) context.Context {
	return context.WithValue(ctx, questionCacheKey{}, cache)
}

func QuestionCacheFrom(ctx context.Context) QuestionCache {
	cache, _ := ctx.Value(questionCacheKey{}).(QuestionCache)
	return cache
}
