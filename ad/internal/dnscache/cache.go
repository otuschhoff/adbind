// Package dnscache scopes the existing bounded wire cache to composed discovery.
// It adds dependency receipts, not an independent answer store or DNS engine.
package dnscache

import (
	"context"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/internal/dnsclient"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
)

const NegativeTTL = time.Minute

type Cache struct {
	mu         sync.Mutex
	wire       *dnsclient.Cache
	now        func() time.Time
	generation uint64
	revision   uint64
	epoch      uint64
	closed     bool
	valid      func(uint64, time.Time) bool
}

func New(entries, bytes int, now func() time.Time, valid func(uint64, time.Time) bool) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{
		wire: dnsclient.NewCache(nil, dnsclient.CacheOptions{MaxEntries: entries, MaxBytes: bytes, Now: now}),
		now:  now, valid: valid,
	}
}

type Receipt struct {
	cache      *Cache
	revision   uint64
	generation uint64
	expires    time.Time
}

func (receipt Receipt) Valid() bool {
	if receipt.cache == nil || receipt.expires.IsZero() {
		return false
	}
	cache := receipt.cache
	cache.mu.Lock()
	valid := !cache.closed && cache.revision == receipt.revision && cache.generation == receipt.generation &&
		cache.now().Before(receipt.expires)
	cache.mu.Unlock()
	return valid && cache.valid(receipt.generation, cache.now())
}

type Dependencies struct {
	mu       sync.Mutex
	receipts []Receipt
	invalid  bool
}

func (deps *Dependencies) Add(receipt Receipt) {
	deps.mu.Lock()
	defer deps.mu.Unlock()
	if receipt.cache == nil || receipt.expires.IsZero() {
		deps.invalid = true
		return
	}
	for i, previous := range deps.receipts {
		if previous.cache == receipt.cache {
			if previous.revision != receipt.revision || previous.generation != receipt.generation {
				deps.invalid = true
			}
			if receipt.expires.Before(previous.expires) {
				deps.receipts[i] = receipt
			}
			return
		}
	}
	deps.receipts = append(deps.receipts, receipt)
}

func (deps *Dependencies) Valid() bool {
	deps.mu.Lock()
	receipts, invalid := append([]Receipt(nil), deps.receipts...), deps.invalid
	deps.mu.Unlock()
	if invalid || len(receipts) == 0 {
		return false
	}
	for _, receipt := range receipts {
		if !receipt.Valid() {
			return false
		}
	}
	return true
}

// CopyTo carries completed producer dependencies into each waiter's collector.
func (deps *Dependencies) CopyTo(ctx context.Context) {
	target, _ := ctx.Value(dependenciesKey{}).(*Dependencies)
	if target == nil {
		return
	}
	deps.mu.Lock()
	defer deps.mu.Unlock()
	if deps.invalid || len(deps.receipts) == 0 {
		target.Add(Receipt{})
	}
	for _, receipt := range deps.receipts {
		target.Add(receipt)
	}
}

type (
	dependenciesKey struct{}
	pendingKey      struct{}
	invalidatedKey  struct{}
)

// WithInvalidation marks a composed refresh whose owner has already discarded
// all discovery dependencies, so each role need not invalidate its sibling.
func WithInvalidation(ctx context.Context) context.Context {
	return context.WithValue(ctx, invalidatedKey{}, true)
}

func Invalidated(ctx context.Context) bool {
	done, _ := ctx.Value(invalidatedKey{}).(bool)
	return done
}

type pendingEntry struct {
	cache   *Cache
	query   dnsmessage.Question
	message *dnsmessage.Message
	token   Receipt
	started time.Time
	limit   time.Duration
}

// Transaction retains only bounded, validated question messages until the
// containing host/SRV lookup has passed whole-result validation.
type Transaction struct {
	entries []pendingEntry
}

func WithTransaction(ctx context.Context) (context.Context, *Transaction) {
	pending := &Transaction{}
	return context.WithValue(ctx, pendingKey{}, pending), pending
}

func (pending *Transaction) Finish(complete bool) {
	if complete {
		for _, entry := range pending.entries {
			entry.cache.Put(entry.query, entry.message, entry.token, entry.started, entry.limit)
		}
	}
	clear(pending.entries)
	pending.entries = nil
}

func Store(ctx context.Context, cache *Cache, query dnsmessage.Question, message *dnsmessage.Message, token Receipt, started time.Time, limit time.Duration) Receipt {
	pending, _ := ctx.Value(pendingKey{}).(*Transaction)
	if pending == nil {
		return cache.Put(query, message, token, started, limit)
	}
	if message == nil {
		return Receipt{}
	}
	token.expires = started.Add(min(Lifetime(message), limit))
	if !token.Valid() {
		return Receipt{}
	}
	pending.entries = append(pending.entries, pendingEntry{cache, query, message, token, started, limit})
	return token
}

func WithDependencies(ctx context.Context, deps *Dependencies) context.Context {
	return context.WithValue(ctx, dependenciesKey{}, deps)
}

func DependenciesFrom(ctx context.Context) *Dependencies {
	deps, _ := ctx.Value(dependenciesKey{}).(*Dependencies)
	return deps
}

func WithCache(ctx context.Context, cache *Cache) context.Context {
	return dnswire.WithQuestionCache(ctx, cache)
}

func Record(ctx context.Context, receipt Receipt) {
	if deps, _ := ctx.Value(dependenciesKey{}).(*Dependencies); deps != nil {
		deps.Add(receipt)
	}
}

func (cache *Cache) Now() time.Time { return cache.now() }

type cachedQuestion struct {
	ctx   context.Context
	cache *Cache
	query dnsmessage.Question
	token Receipt
}

func (cache *Cache) BeginQuestion(ctx context.Context, generation uint64, query dnsmessage.Question) dnswire.CachedQuestion {
	return cachedQuestion{ctx, cache, query, cache.Begin(generation)}
}

func (question cachedQuestion) Get() (*dnsmessage.Message, bool) {
	message, receipt, ok := question.cache.Get(question.query, question.token)
	if ok {
		Record(question.ctx, receipt)
	}
	return message, ok
}

func (question cachedQuestion) Put(message *dnsmessage.Message, started time.Time, limit time.Duration) {
	Record(question.ctx, Store(question.ctx, question.cache, question.query, message, question.token, started, limit))
}

func (question cachedQuestion) Failed() { Record(question.ctx, Receipt{}) }

func (cache *Cache) Revision() uint64 {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return cache.epoch
}

// Begin fixes a query's publication revision. Older/invalidation-racing work
// may finish for its caller, but cannot populate newer cache state.
func (cache *Cache) Begin(generation uint64) Receipt {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.closed || generation < cache.generation {
		return Receipt{}
	}
	if generation != cache.generation {
		cache.wire.Clear()
		cache.generation = generation
		cache.revision++
	}
	return Receipt{cache: cache, generation: generation, revision: cache.revision}
}

func (cache *Cache) Get(query dnsmessage.Question, token Receipt) (*dnsmessage.Message, Receipt, bool) {
	if token.cache != cache || !cache.valid(token.generation, cache.now()) {
		return nil, Receipt{}, false
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if token.cache != cache || cache.closed || cache.revision != token.revision {
		return nil, Receipt{}, false
	}
	message, expires, ok := cache.wire.GetWithExpiry(dnsclient.Key(query.Name.String(), query.Type), NegativeTTL)
	token.expires = expires
	return message, token, ok
}

func Lifetime(message *dnsmessage.Message) time.Duration {
	return dnsclient.TTL(message, NegativeTTL)
}

func (cache *Cache) Put(query dnsmessage.Question, message *dnsmessage.Message, token Receipt, started time.Time, limit time.Duration) Receipt {
	if message == nil {
		return Receipt{}
	}
	ttl := min(Lifetime(message), limit)
	expires := started.Add(ttl)
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if token.cache != cache || cache.closed || token.revision != cache.revision || !cache.now().Before(expires) {
		return Receipt{}
	}
	cache.wire.Put(dnsclient.Key(query.Name.String(), query.Type), message, expires.Sub(cache.now()))
	// Reuse expiry from the actual bounded store; an over-budget entry may not
	// be retained, but its complete result still has a conservative TTL lease.
	token.expires = expires
	return token
}

func (cache *Cache) Invalidate() {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.revision++
	cache.epoch++
	cache.wire.Clear()
}

func (cache *Cache) Close() {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.closed = true
	cache.revision++
	cache.epoch++
	cache.wire.Clear()
}
