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

// NegativeTTL caps retention of validated negative DNS responses.
const NegativeTTL = time.Minute

// Cache ties bounded wire answers to the owning discovery generation.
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

// New creates an in-memory cache; valid checks whether a generation is still qualified.
func New(entries, bytes int, now func() time.Time, valid func(uint64, time.Time) bool) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{
		wire: dnsclient.NewCache(dnsclient.CacheOptions{MaxEntries: entries, MaxBytes: bytes, Now: now}),
		now:  now, valid: valid,
	}
}

// Receipt identifies the generation and, after lookup or storage, the expiry of a result.
type Receipt struct {
	cache      *Cache
	revision   uint64
	generation uint64
	expires    time.Time
}

// Valid reports whether the receipt is unexpired and its cache generation is still qualified.
func (receipt Receipt) Valid() bool {
	if receipt.cache == nil || receipt.expires.IsZero() {
		return false
	}
	cache := receipt.cache
	cache.mu.Lock()
	now := cache.now()
	valid := !cache.closed && cache.revision == receipt.revision && cache.generation == receipt.generation &&
		now.Before(receipt.expires)
	check := cache.valid
	cache.mu.Unlock()
	return valid && (check == nil || check(receipt.generation, now))
}

// Dependencies tracks the DNS receipts required to reuse a discovery result.
type Dependencies struct {
	mu       sync.Mutex
	receipts []Receipt
	invalid  bool
}

// Add retains the earliest expiry per cache and marks incomplete or conflicting evidence invalid.
func (deps *Dependencies) Add(receipt Receipt) {
	if deps == nil {
		return
	}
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

// Valid requires at least one receipt and current evidence from every dependency.
func (deps *Dependencies) Valid() bool {
	if deps == nil {
		return false
	}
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
	if deps == nil || ctx == nil {
		return
	}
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

// Invalidated reports whether the refresh owner already discarded discovery dependencies.
func Invalidated(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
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

// WithTransaction stages cache writes until the caller validates the whole lookup.
func WithTransaction(ctx context.Context) (context.Context, *Transaction) {
	pending := &Transaction{}
	return context.WithValue(ctx, pendingKey{}, pending), pending
}

// Finish publishes staged writes only when validation completed, then discards the staging data.
func (pending *Transaction) Finish(complete bool) {
	if pending == nil {
		return
	}
	if complete {
		for i := range pending.entries {
			entry := &pending.entries[i]
			entry.cache.Put(entry.query, entry.message, entry.token, entry.started, entry.limit)
		}
	}
	clear(pending.entries)
	pending.entries = nil
}

// Store stages a validated answer when a transaction is present, or writes it immediately otherwise.
func Store(ctx context.Context, cache *Cache, query dnsmessage.Question, message *dnsmessage.Message, token Receipt, started time.Time, limit time.Duration) Receipt {
	var pending *Transaction
	if ctx != nil {
		pending, _ = ctx.Value(pendingKey{}).(*Transaction)
	}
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

// WithDependencies attaches the receipt collector for this discovery lookup.
func WithDependencies(ctx context.Context, deps *Dependencies) context.Context {
	return context.WithValue(ctx, dependenciesKey{}, deps)
}

// DependenciesFrom returns the attached collector, or nil if none was installed.
func DependenciesFrom(ctx context.Context) *Dependencies {
	deps, _ := ctx.Value(dependenciesKey{}).(*Dependencies)
	return deps
}

// WithCache installs the discovery-owned cache on the shared DNS query path.
func WithCache(ctx context.Context, cache *Cache) context.Context {
	return dnswire.WithQuestionCache(ctx, cache)
}

// Record adds a receipt to the lookup's collector if one is attached.
func Record(ctx context.Context, receipt Receipt) {
	if deps, _ := ctx.Value(dependenciesKey{}).(*Dependencies); deps != nil {
		deps.Add(receipt)
	}
}

// Now reads the same clock used to evaluate cache expiry.
func (cache *Cache) Now() time.Time { return cache.now() }

type cachedQuestion struct {
	ctx   context.Context
	cache *Cache
	query dnsmessage.Question
	token Receipt
}

// BeginQuestion binds a query to the current publication revision and receipt collector.
//
//nolint:ireturn // Implements the private dnswire.QuestionCache interface.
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

// Revision returns the explicit invalidation epoch used by discovery callers.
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

// Get returns an independently decoded answer and its receipt on a qualified cache hit.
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

// Lifetime returns the retention allowed by the DNS records and negative TTL cap.
func Lifetime(message *dnsmessage.Message) time.Duration {
	return dnsclient.TTL(message, NegativeTTL)
}

// Put retains a validated answer within its TTL and the caller's retention limit.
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

// Invalidate discards stored answers and prevents earlier producers from repopulating the cache.
func (cache *Cache) Invalidate() {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.revision++
	cache.epoch++
	cache.wire.Clear()
}

// Close discards retained answers and permanently prevents reuse and publication.
func (cache *Cache) Close() {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.closed = true
	cache.revision++
	cache.epoch++
	cache.wire.Clear()
}
