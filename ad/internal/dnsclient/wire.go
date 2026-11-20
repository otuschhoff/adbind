package dnsclient

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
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

// Prefix namespaces persisted wire cache entries.
const Prefix = "dns:wire:v1:"

const (
	queryTimeout      = 5 * time.Second
	attemptTimeout    = 2 * time.Second
	maxTierServers    = 32
	concurrentServers = 4
	maxAliases        = 8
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
	store                Store
	diskReadDisabled     bool
	flights              flight.Group
	report               func(string, error)
}

// NewCache creates an in-memory cache with optional persistent storage.
func NewCache(store Store, opts CacheOptions) *Cache {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MaxEntries == 0 {
		opts.MaxEntries = DefaultCacheMaxEntries
	}
	if opts.MaxBytes == 0 {
		opts.MaxBytes = DefaultCacheMaxBytes
	}
	return &Cache{entries: make(map[string]Entry), maxEntries: opts.MaxEntries, maxBytes: opts.MaxBytes, now: opts.Now, store: store, report: opts.Report}
}

// Key identifies a question by its canonical name and record type.
func Key(name string, kind dnsmessage.Type) string {
	return strings.ToLower(ensureTrailingDot(strings.TrimSpace(name))) + ":" + strconv.Itoa(int(kind))
}

// Invalidate removes all cached types for name and fences older producers.
func (cache *Cache) Invalidate(name string) {
	prefix := strings.ToLower(ensureTrailingDot(strings.TrimSpace(name))) + ":"
	cache.mu.Lock()
	cache.epoch++
	for key, entry := range cache.entries {
		if strings.HasPrefix(key, prefix) {
			cache.bytes -= len(entry.Packet) + len(key)
			delete(cache.entries, key)
		}
	}
	defer cache.mu.Unlock()
	if cache.store != nil {
		err := cache.store.DeletePrefix(Prefix + prefix)
		if err != nil {
			// Failed invalidation cannot resurrect old disk entries in this cache.
			cache.diskReadDisabled = true
			cache.reportError("delete", err)
		}
	}
}

// Get returns an owned response with its resource TTLs aged to the time of the hit.
func (cache *Cache) Get(key string, negativeLimits ...time.Duration) (*dnsmessage.Message, bool) {
	message, _, found := cache.GetWithExpiry(key, negativeLimits...)
	return message, found
}

// GetWithExpiry returns an owned wire snapshot and its exact retention deadline.
func (cache *Cache) GetWithExpiry(key string, negativeLimits ...time.Duration) (*dnsmessage.Message, time.Time, bool) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	entry, found := cache.entries[key]
	fromDisk := !found && cache.store != nil && !cache.diskReadDisabled
	if fromDisk {
		var err error
		found, err = cache.store.GetJSON(Prefix+key, &entry)
		if err != nil {
			cache.reportError("read", err)
			return nil, time.Time{}, false
		}
	}
	corruptMiss := func() (*dnsmessage.Message, time.Time, bool) {
		if fromDisk {
			cache.reportError("read", ErrCorrupt)
		}
		return nil, time.Time{}, false
	}
	if found && (entry.Version != 1 || entry.StoredAt.IsZero() || entry.ExpiresAt.IsZero()) {
		return corruptMiss()
	}
	if !found || len(entry.Packet)+len(key) > cache.maxBytes || !cache.now().Before(entry.ExpiresAt) {
		cache.removeEntry(key)
		return nil, time.Time{}, false
	}
	var message dnsmessage.Message
	if err := message.Unpack(entry.Packet); err != nil {
		return corruptMiss()
	}
	negativeLimit := math.MaxUint32 * time.Second
	if len(negativeLimits) > 0 {
		negativeLimit = negativeLimits[0]
	}
	if !cache.validResponse(&message, key, entry, negativeLimit) {
		return corruptMiss()
	}
	ageResourceTTLs(&message, cache.now().Sub(entry.StoredAt))
	return &message, entry.ExpiresAt, true
}

func (cache *Cache) validResponse(message *dnsmessage.Message, key string, entry Entry, negativeLimit time.Duration) bool {
	if !message.Response || message.Truncated || message.OpCode != 0 || len(message.Questions) != 1 {
		return false
	}
	question := message.Questions[0]
	if question.Class != dnsmessage.ClassINET || Key(question.Name.String(), question.Type) != key {
		return false
	}
	if entry.StoredAt.After(cache.now()) || !entry.ExpiresAt.After(entry.StoredAt) ||
		entry.ExpiresAt.After(entry.StoredAt.Add(TTL(message, negativeLimit))) {
		return false
	}
	return validAnswerChain(message.Answers, question)
}

func validAnswerChain(answers []dnsmessage.Resource, question dnsmessage.Question) bool {
	owner := question.Name.String()
	for _, answer := range answers {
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
	if ttl <= 0 {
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
	if cache.store != nil {
		err := cache.store.SetJSONBounded(Prefix+key, Prefix, entry, entry.ExpiresAt, cache.maxEntries, cache.maxBytes)
		if err != nil {
			cache.diskReadDisabled = true
			cache.reportError("write", err)
		}
	}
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
	for _, answer := range message.Answers {
		if answer.Header.Type == kind {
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
	for index := 0; index < max(len(preferred), len(fallback)); index++ {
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
	return walkAliases(question, func(q dnsmessage.Question) (*dnsmessage.Message, error) {
		if completed == nil {
			return exchangeOnce(ctx, server, q, dial)
		}
		started := time.Now()
		endpoint := Endpoint(server, "53")
		message, peer, err := dnswire.ExchangeWithPeer(ctx, endpoint, q, dnswire.Dial(dial), dnswire.Limits{})
		if err != nil {
			return nil, err //nolint:wrapcheck // Admission feedback receives the original wire error.
		}
		completed(completedExchange{event: observe.ExchangeEvent{
			Protocol: "dns", Request: q.Type.String(),
			Server: endpoint, Address: peer.Address, Transport: peer.Transport,
		}, started: started})
		return message, nil
	}, func(message *dnsmessage.Message, owner string) ([]dnsmessage.Resource, []dnsmessage.Resource) {
		return dnswire.Answers(message, owner, question.Type)
	})
}

type aliasChain struct {
	visited map[string]bool
	records []dnsmessage.Resource
}

type selectAnswers func(*dnsmessage.Message, string) ([]dnsmessage.Resource, []dnsmessage.Resource)

func walkAliases(question dnsmessage.Question, query func(dnsmessage.Question) (*dnsmessage.Message, error), answers selectAnswers) (*dnsmessage.Message, error) {
	original := question
	chain := aliasChain{visited: make(map[string]bool)}
	authoritative := true
	for range maxAliases {
		owner := strings.ToLower(question.Name.String())
		if err := chain.visit(owner); err != nil {
			return nil, err
		}
		message, err := query(question)
		if err != nil {
			return nil, err
		}
		authoritative = authoritative && message.Authoritative
		message.Authoritative = authoritative
		message.AuthenticData = false
		next, err := chain.readResponse(message, owner, original, answers)
		if err != nil {
			return nil, err
		}
		if next == "" {
			return message, nil
		}
		question.Name, err = dnsmessage.NewName(next)
		if err != nil {
			return nil, fmt.Errorf("name CNAME target: %w", err)
		}
		// The alias target is already visited; allow the next query for it.
		delete(chain.visited, next)
	}
	return nil, &net.DNSError{Err: "CNAME chain too long", IsTemporary: true}
}

func (chain *aliasChain) readResponse(message *dnsmessage.Message, owner string, original dnsmessage.Question, answers selectAnswers) (string, error) {
	current := owner
	for {
		records, aliases := answers(message, current)
		if len(aliases) > 1 {
			return "", &net.DNSError{Err: "ambiguous CNAME", IsTemporary: true}
		}
		if len(records) > 0 || len(aliases) == 0 {
			assembled := chain.records
			assembled = append(assembled, records...)
			message.Answers = assembled
			message.Questions = []dnsmessage.Question{original}
			message.Additionals = nil
			if len(records) == 0 && len(chain.records) > 0 && message.RCode == dnsmessage.RCodeSuccess && current != owner {
				return current, nil
			}
			return "", nil
		}
		target, err := chain.follow(aliases[0])
		if err != nil {
			return "", err
		}
		current = target
	}
}

func (chain *aliasChain) follow(alias dnsmessage.Resource) (string, error) {
	cname, ok := alias.Body.(*dnsmessage.CNAMEResource)
	if !ok || cname == nil {
		return "", &net.DNSError{Err: "invalid CNAME data", IsTemporary: true}
	}
	chain.records = append(chain.records, alias)
	target := strings.ToLower(cname.CNAME.String())
	if err := chain.visit(target); err != nil {
		return "", err
	}
	if len(chain.records) >= maxAliases {
		return "", &net.DNSError{Err: "CNAME chain too long", IsTemporary: true}
	}
	return target, nil
}

func (chain *aliasChain) visit(owner string) error {
	if chain.visited[owner] {
		return &net.DNSError{Err: "CNAME loop", IsTemporary: true}
	}
	chain.visited[owner] = true
	return nil
}

func exchangeOnce(ctx context.Context, server string, question dnsmessage.Question, dial Dial) (*dnsmessage.Message, error) {
	return dnswire.Exchange(ctx, Endpoint(server, "53"), question, dnswire.Dial(dial), dnswire.Limits{}) //nolint:wrapcheck // Keep the same wire error as the peer-aware path.
}

// LookupSRV returns the canonical name and SRV records in priority order.
func (r *Resolver) LookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	message, err := r.resolveSuccessfulName(ctx, name, dnsmessage.TypeSRV)
	if err != nil {
		return "", nil, err
	}
	canonical := ensureTrailingDot(name)
	var records []*net.SRV
	for _, resource := range message.Answers {
		switch body := resource.Body.(type) {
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
		for _, resource := range message.Answers {
			switch body := resource.Body.(type) {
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
		var builder strings.Builder
		for index := len(ip) - 1; index >= 0; index-- {
			fmt.Fprintf(&builder, "%x.%x.", ip[index]&15, ip[index]>>4)
		}
		name = builder.String() + "ip6.arpa."
	}
	message, err := r.resolveSuccessfulName(ctx, name, dnsmessage.TypePTR)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, resource := range message.Answers {
		if body, ok := resource.Body.(*dnsmessage.PTRResource); ok {
			names = append(names, body.PTR.String())
		}
	}
	if len(names) == 0 {
		return nil, &net.DNSError{Err: "no PTR data", Name: address, IsNotFound: true}
	}
	return names, nil
}
