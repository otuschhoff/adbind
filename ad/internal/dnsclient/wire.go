package dnsclient

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/internal/dnswire"
	"github.com/otuschhoff/adbind/ad/internal/flight"
	"github.com/otuschhoff/adbind/ad/observe"
)

const (
	queryTimeout      = 5 * time.Second
	attemptTimeout    = 2 * time.Second
	maxTierServers    = 32
	concurrentServers = 4
)

// Cache capacity defaults and bounds, in entries and bytes.
const (
	DefaultCacheMaxEntries = 4096
	DefaultCacheMaxBytes   = 16 << 20
	MinCacheEntries        = 1
	MaxCacheEntries        = 1000000
	MinCacheBytes          = 4096
	MaxCacheBytes          = 1 << 30
)

// Entry is a packed DNS response and its retention metadata.
type Entry struct {
	Version   int
	Packet    []byte
	StoredAt  time.Time
	ExpiresAt time.Time
}

// Cache retains bounded DNS responses and coalesces their producers.
type Cache struct {
	epoch                uint64
	mu                   sync.Mutex
	entries              map[string]Entry
	bytes                int
	maxEntries, maxBytes int
	now                  func() time.Time
	flights              flight.Group
}

// NewCache creates an in-memory cache.
func NewCache(opts CacheOptions) *Cache {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MaxEntries == 0 {
		opts.MaxEntries = DefaultCacheMaxEntries
	}
	if opts.MaxBytes == 0 {
		opts.MaxBytes = DefaultCacheMaxBytes
	}
	return &Cache{entries: make(map[string]Entry), maxEntries: opts.MaxEntries, maxBytes: opts.MaxBytes, now: opts.Now}
}

// Key identifies a question by its canonical name and record type.
func Key(name string, kind dnsmessage.Type) string {
	return strings.ToLower(ensureTrailingDot(strings.TrimSpace(name))) + ":" + strconv.Itoa(int(kind))
}

// Invalidate removes all cached types for name and fences older producers.
func (cache *Cache) Invalidate(name string) {
	if cache == nil {
		return
	}
	prefix := strings.ToLower(ensureTrailingDot(strings.TrimSpace(name))) + ":"
	cache.mu.Lock()
	cache.epoch++
	for key, entry := range cache.entries {
		if strings.HasPrefix(key, prefix) {
			cache.bytes -= len(entry.Packet) + len(key)
			delete(cache.entries, key)
		}
	}
	cache.mu.Unlock()
}

// Snapshot reports the current entry count and retained bytes.
func (cache *Cache) Snapshot() (int, int) {
	if cache == nil {
		return 0, 0
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return len(cache.entries), cache.bytes
}

// Clear removes all entries and fences older producers.
func (cache *Cache) Clear() {
	if cache == nil {
		return
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.epoch++
	clear(cache.entries)
	cache.bytes = 0
}

// Get returns an owned response with its resource TTLs aged to the time of the hit.
func (cache *Cache) Get(key string, negativeLimits ...time.Duration) (*dnsmessage.Message, bool) {
	message, _, found := cache.GetWithExpiry(key, negativeLimits...)
	return message, found
}

// GetWithExpiry returns an owned wire snapshot and its exact retention deadline.
func (cache *Cache) GetWithExpiry(key string, negativeLimits ...time.Duration) (*dnsmessage.Message, time.Time, bool) {
	if cache == nil {
		return nil, time.Time{}, false
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	now := cache.now()
	entry, found := cache.entries[key]
	if !found || len(entry.Packet)+len(key) > cache.maxBytes || !now.Before(entry.ExpiresAt) {
		cache.removeEntry(key)
		return nil, time.Time{}, false
	}
	var message dnsmessage.Message
	if err := message.Unpack(entry.Packet); err != nil {
		cache.removeEntry(key)
		return nil, time.Time{}, false
	}
	negativeLimit := math.MaxUint32 * time.Second
	if len(negativeLimits) > 0 {
		negativeLimit = negativeLimits[0]
	}
	if !validCachedResponse(&message, key, entry, now, negativeLimit) {
		cache.removeEntry(key)
		return nil, time.Time{}, false
	}
	ageResourceTTLs(&message, now.Sub(entry.StoredAt))
	return &message, entry.ExpiresAt, true
}

func validCachedResponse(message *dnsmessage.Message, key string, entry Entry, now time.Time, negativeLimit time.Duration) bool {
	if !message.Response || message.Truncated || message.OpCode != 0 || len(message.Questions) != 1 {
		return false
	}
	question := message.Questions[0]
	if question.Class != dnsmessage.ClassINET || Key(question.Name.String(), question.Type) != key {
		return false
	}
	if entry.StoredAt.After(now) || !entry.ExpiresAt.After(entry.StoredAt) ||
		entry.ExpiresAt.After(entry.StoredAt.Add(TTL(message, negativeLimit))) {
		return false
	}
	return validAnswerChain(message.Answers, question)
}

func validAnswerChain(answers []dnsmessage.Resource, question dnsmessage.Question) bool {
	owner := question.Name.String()
	for i := range answers {
		answer := &answers[i]
		if answer.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(answer.Header.Name.String(), owner) {
			return false
		}
		if cname, ok := answer.Body.(*dnsmessage.CNAMEResource); ok {
			owner = cname.CNAME.String()
		} else if answer.Header.Type != question.Type {
			return false
		}
	}
	return true
}

func ageResourceTTLs(message *dnsmessage.Message, age time.Duration) {
	elapsed := boundedTTLSeconds(age)
	for _, section := range [][]dnsmessage.Resource{message.Answers, message.Authorities, message.Additionals} {
		for index := range section {
			section[index].Header.TTL -= min(section[index].Header.TTL, elapsed)
		}
	}
}

func boundedTTLSeconds(ttl time.Duration) uint32 {
	seconds := ttl / time.Second
	if seconds < 0 {
		return 0
	}
	if seconds > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(seconds)
}

// Put retains a packed snapshot for ttl if the optional generation is still current.
func (cache *Cache) Put(key string, message *dnsmessage.Message, ttl time.Duration, generation ...uint64) {
	if cache == nil || message == nil || ttl <= 0 {
		return
	}
	packet, err := message.Pack()
	if err != nil || len(packet)+len(key) > cache.maxBytes {
		return
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if len(generation) > 0 && cache.epoch != generation[0] {
		return
	}
	cache.removeEntry(key)
	for len(cache.entries) >= cache.maxEntries || cache.bytes+len(packet)+len(key) > cache.maxBytes {
		if !cache.evictOldest() {
			return
		}
	}
	now := cache.now()
	entry := Entry{1, packet, now, now.Add(ttl)}
	cache.entries[key] = entry
	cache.bytes += len(packet) + len(key)
}

// removeEntry requires cache.mu to be held.
func (cache *Cache) removeEntry(key string) {
	if entry, found := cache.entries[key]; found {
		cache.bytes -= len(entry.Packet) + len(key)
		delete(cache.entries, key)
	}
}

// evictOldest requires cache.mu to be held.
func (cache *Cache) evictOldest() bool {
	var oldest string
	for candidate, entry := range cache.entries {
		if oldest == "" || entry.StoredAt.Before(cache.entries[oldest].StoredAt) {
			oldest = candidate
		}
	}
	if oldest == "" {
		return false
	}
	cache.removeEntry(oldest)
	return true
}

// TTL returns the maximum lifetime supported by the response and negative limit.
func TTL(message *dnsmessage.Message, negativeLimit time.Duration) time.Duration {
	return dnswire.AnswerTTL(message, negativeLimit)
}

// ResponseError maps unsuccessful DNS response codes to lookup errors.
func ResponseError(message *dnsmessage.Message) error {
	switch message.RCode {
	case dnsmessage.RCodeSuccess:
		return nil
	case dnsmessage.RCodeNameError:
		return &net.DNSError{Err: "no such host", Name: message.Questions[0].Name.String(), IsNotFound: true}
	case dnsmessage.RCodeFormatError, dnsmessage.RCodeServerFailure, dnsmessage.RCodeNotImplemented, dnsmessage.RCodeRefused:
		// Treat other defined and unknown response codes alike.
	}
	return &net.DNSError{Err: fmt.Sprintf("DNS response code %d", message.RCode), Name: message.Questions[0].Name.String(), IsTemporary: true}
}

// ResolveDNS resolves an IN question, sharing cache misses with other callers.
func (r *Resolver) ResolveDNS(ctx context.Context, question dnsmessage.Question) (*dnsmessage.Message, error) {
	ctx, observed := r.Hooks.StartOperation(ctx, "dns_resolve")
	var err error
	defer func() { observed(err) }()
	answer, err := r.resolveDNS(ctx, question)
	return answer, err
}

func contextErr(ctx context.Context) error {
	return ctx.Err() //nolint:wrapcheck // Preserve the resolver's exact cancellation sentinels.
}

func (r *Resolver) resolveDNS(ctx context.Context, question dnsmessage.Question) (*dnsmessage.Message, error) {
	if err := contextErr(ctx); err != nil {
		return nil, err
	}
	if question.Class != dnsmessage.ClassINET {
		return nil, &net.DNSError{Err: "unsupported DNS class", IsTemporary: true}
	}
	key := Key(question.Name.String(), question.Type)
	r.metric("request")
	if message, found := r.Cache.Get(key, r.NegativeTTL); found && message != nil {
		r.metric("hit")
		return message, nil
	}
	r.metric("miss")
	r.Cache.mu.Lock()
	epoch := r.Cache.epoch
	r.Cache.mu.Unlock()
	result, err, _ := r.Cache.flights.Do(ctx, key+":"+strconv.FormatUint(epoch, 10), func(work context.Context) (any, error) {
		return r.fetchPacket(work, question, key, epoch)
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve producer errors and waiter cancellation unchanged.
	}
	packet, ok := result.([]byte)
	if !ok {
		return nil, ErrCorrupt
	}
	var snapshot dnsmessage.Message
	if err := snapshot.Unpack(packet); err != nil {
		return nil, fmt.Errorf("unpack shared DNS response: %w", err)
	}
	return &snapshot, nil
}

func (r *Resolver) fetchPacket(ctx context.Context, question dnsmessage.Question, key string, epoch uint64) ([]byte, error) {
	if message, found := r.Cache.Get(key, r.NegativeTTL); found && message != nil {
		return packResponse(message)
	}
	name, err := dnsmessage.NewName(strings.ToLower(question.Name.String()))
	if err != nil {
		return nil, fmt.Errorf("normalize DNS question: %w", err)
	}
	question.Name = name
	message, err := r.lookupWireTiers(ctx, question)
	if err != nil {
		return nil, err
	}
	if err := contextErr(ctx); err != nil {
		return nil, err
	}
	ttl := TTL(message, r.NegativeTTL)
	capNegativeSOATTL(message, question.Type, ttl)
	r.Cache.Put(key, message, ttl, epoch)
	return packResponse(message)
}

func packResponse(message *dnsmessage.Message) ([]byte, error) {
	packet, err := message.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack shared DNS response: %w", err)
	}
	return packet, nil
}

func capNegativeSOATTL(message *dnsmessage.Message, kind dnsmessage.Type, ttl time.Duration) {
	for i := range message.Answers {
		if message.Answers[i].Header.Type == kind {
			return
		}
	}
	limit := boundedTTLSeconds(ttl)
	for index := range message.Authorities {
		header := &message.Authorities[index].Header
		if header.Type == dnsmessage.TypeSOA {
			header.TTL = min(header.TTL, limit)
		}
	}
}

type wireTarget struct {
	server string
	ready  time.Time
}

type wireOutcome struct {
	message   *dnsmessage.Message
	err       error
	exchanges []completedExchange
}

func wireTargets(preferred, fallback []string, delay time.Duration) []wireTarget {
	preferred = preferred[:min(len(preferred), maxTierServers)]
	fallback = fallback[:min(len(fallback), maxTierServers)]
	targets := make([]wireTarget, 0, len(preferred)+len(fallback))
	var ready time.Time
	if delay > 0 {
		ready = time.Now().Add(delay)
	}
	for index := range max(len(preferred), len(fallback)) {
		if index < len(preferred) {
			targets = append(targets, wireTarget{server: preferred[index]})
		}
		if index < len(fallback) {
			targets = append(targets, wireTarget{server: fallback[index], ready: ready})
		}
	}
	return targets
}

func (r *Resolver) attemptWire(work context.Context, question dnsmessage.Question, server string) wireOutcome {
	complete, admitted := r.beginAttempt(question.Name.String(), server)
	if !admitted {
		return wireOutcome{err: &net.DNSError{Err: "DNS endpoint in backoff", IsTemporary: true}}
	}
	attempt, stop := context.WithTimeout(work, attemptTimeout)
	var exchanges []completedExchange
	message, err := exchange(dnswire.WithHooks(attempt, r.Hooks), server, question, r.Dial, func(event completedExchange) {
		exchanges = append(exchanges, event)
	})
	stop()
	feedback := err
	if err == nil {
		feedback = ResponseError(message)
	}
	if work.Err() != nil {
		feedback = context.Canceled
	}
	complete(feedback)
	if err == nil && message.RCode != dnsmessage.RCodeSuccess && message.RCode != dnsmessage.RCodeNameError {
		err = feedback
	}
	return wireOutcome{message: message, err: err, exchanges: exchanges}
}

func (r *Resolver) lookupWireTiers(ctx context.Context, question dnsmessage.Question) (*dnsmessage.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	preferred, fallback := r.Plan(question.Name.String())
	targets := wireTargets(preferred, fallback, r.Fallback)
	var winner *dnsmessage.Message
	var failures []error
	err := dnswire.Race(ctx, targets, concurrentServers, func(job wireTarget) time.Time { return job.ready },
		func(work context.Context, job wireTarget) wireOutcome {
			return r.attemptWire(work, question, job.server)
		}, func(result wireOutcome) bool {
			if result.err == nil {
				winner = result.message
				for _, exchange := range result.exchanges {
					r.Hooks.Exchanged(ctx, exchange.event, exchange.started, nil)
				}
				return true
			}
			failures = append(failures, result.err)
			return false
		})
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the race's cancellation result.
	}
	if winner != nil {
		return winner, nil
	}
	if len(failures) == 0 {
		return nil, &net.DNSError{Err: "no DNS servers configured", IsTemporary: true}
	}
	return nil, errors.Join(failures...)
}

// Exchange resolves a question against one endpoint, following CNAMEs as needed.
func Exchange(ctx context.Context, server string, question dnsmessage.Question, dial Dial) (*dnsmessage.Message, error) {
	return exchange(ctx, server, question, dial, nil)
}

type completedExchange struct {
	event   observe.ExchangeEvent
	started time.Time
}

func exchange(ctx context.Context, server string, question dnsmessage.Question, dial Dial, completed func(completedExchange)) (*dnsmessage.Message, error) {
	return dnswire.WalkAliases(question, func(q dnsmessage.Question) (*dnsmessage.Message, error) { //nolint:wrapcheck // Preserve the wire error for endpoint feedback.
		if completed == nil {
			return exchangeOnce(ctx, server, q, dial)
		}
		started := time.Now()
		endpoint := Endpoint(server, dnswire.DefaultPort)
		message, peer, err := dnswire.ExchangeWithPeer(ctx, endpoint, q, dnswire.Dial(dial), dnswire.Limits{})
		if err != nil {
			return nil, err //nolint:wrapcheck // Admission feedback receives the original wire error.
		}
		completed(completedExchange{event: observe.ExchangeEvent{
			Protocol: "dns", Request: q.Type.String(),
			Server: endpoint, Address: peer.Address, Transport: peer.Transport,
		}, started: started})
		return message, nil
	})
}

func exchangeOnce(ctx context.Context, server string, question dnsmessage.Question, dial Dial) (*dnsmessage.Message, error) {
	return dnswire.Exchange(ctx, Endpoint(server, dnswire.DefaultPort), question, dnswire.Dial(dial), dnswire.Limits{}) //nolint:wrapcheck // Keep the same wire error as the peer-aware path.
}

// LookupSRV returns the canonical name and SRV records in priority order.
func (r *Resolver) LookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	message, err := r.resolveSuccessfulName(ctx, name, dnsmessage.TypeSRV)
	if err != nil {
		return "", nil, err
	}
	canonical := ensureTrailingDot(name)
	var records []*net.SRV
	for i := range message.Answers {
		switch body := message.Answers[i].Body.(type) {
		case *dnsmessage.CNAMEResource:
			canonical = body.CNAME.String()
		case *dnsmessage.SRVResource:
			records = append(records, &net.SRV{Target: body.Target.String(), Port: body.Port, Priority: body.Priority, Weight: body.Weight})
		}
	}
	if len(records) == 0 {
		return canonical, nil, &net.DNSError{Err: "no SRV data", Name: name, IsNotFound: true}
	}
	sort.SliceStable(records, func(left, right int) bool { return records[left].Priority < records[right].Priority })
	return canonical, records, nil
}

// ResolveName normalizes name and resolves a question of the given type.
func (r *Resolver) ResolveName(ctx context.Context, name string, kind dnsmessage.Type) (*dnsmessage.Message, error) {
	normalized, err := dnsmessage.NewName(strings.ToLower(ensureTrailingDot(strings.TrimSpace(name))))
	if err != nil {
		return nil, fmt.Errorf("normalize DNS name: %w", err)
	}
	return r.ResolveDNS(ctx, dnsmessage.Question{Name: normalized, Type: kind, Class: dnsmessage.ClassINET})
}

func (r *Resolver) resolveSuccessfulName(ctx context.Context, name string, kind dnsmessage.Type) (*dnsmessage.Message, error) {
	message, err := r.ResolveName(ctx, name, kind)
	if err != nil {
		return nil, err
	}
	if message == nil {
		return nil, ErrCorrupt
	}
	if err := ResponseError(message); err != nil {
		return nil, err
	}
	return message, nil
}

// LookupHost returns IPv4 and IPv6 addresses, accepting partial success.
func (r *Resolver) LookupHost(ctx context.Context, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if address := net.ParseIP(name); address != nil {
		return []string{address.String()}, contextErr(ctx)
	}
	var addresses []string
	var failures []error
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		message, err := r.resolveSuccessfulName(ctx, name, kind)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		for i := range message.Answers {
			switch body := message.Answers[i].Body.(type) {
			case *dnsmessage.AResource:
				addresses = append(addresses, net.IP(body.A[:]).String())
			case *dnsmessage.AAAAResource:
				addresses = append(addresses, net.IP(body.AAAA[:]).String())
			}
		}
	}
	if err := contextErr(ctx); err != nil {
		return nil, err
	}
	if len(addresses) > 0 {
		return addresses, nil
	}
	if len(failures) > 0 {
		return nil, errors.Join(failures...)
	}
	return nil, &net.DNSError{Err: "no address data", Name: name, IsNotFound: true}
}

// LookupAddr resolves an IP address to its PTR names.
func (r *Resolver) LookupAddr(ctx context.Context, address string) ([]string, error) {
	ip := net.ParseIP(address)
	if ip == nil {
		return nil, &net.DNSError{Err: "invalid IP address", Name: address}
	}
	var name string
	if ipv4 := ip.To4(); ipv4 != nil {
		name = fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", ipv4[3], ipv4[2], ipv4[1], ipv4[0])
	} else {
		const (
			hexNibbleMask  = 0x0f
			hexNibbleShift = 4
		)
		var builder strings.Builder
		for _, i := range slices.Backward(ip) {
			fmt.Fprintf(&builder, "%x.%x.", i&hexNibbleMask, i>>hexNibbleShift)
		}
		name = builder.String() + "ip6.arpa."
	}
	message, err := r.resolveSuccessfulName(ctx, name, dnsmessage.TypePTR)
	if err != nil {
		return nil, err
	}
	var names []string
	for i := range message.Answers {
		if body, ok := message.Answers[i].Body.(*dnsmessage.PTRResource); ok {
			names = append(names, body.PTR.String())
		}
	}
	if len(names) == 0 {
		return nil, &net.DNSError{Err: "no PTR data", Name: address, IsNotFound: true}
	}
	return names, nil
}
