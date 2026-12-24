package dnsowner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

// Prefix namespaces persisted wire cache entries.
const Prefix = "dns:wire:v1:"

const (
	wireCacheVersion  = 1
	queryTimeout      = 5 * time.Second
	attemptTimeout    = 2 * time.Second
	maxTierServers    = 32
	concurrentServers = 4
	ipv6PTRLen        = 73 // 32 nibbles * 2 ("x.") + len("ip6.arpa.")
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
	flights              netutil.Flights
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
		found, err = cache.store.GetCBOR(Prefix+key, &entry)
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
	if found && (entry.Version != wireCacheVersion || entry.StoredAt.IsZero() || entry.ExpiresAt.IsZero()) {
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
	for _, section := range [3][]dnsmessage.Resource{message.Answers, message.Authorities, message.Additionals} {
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
	entry := Entry{wireCacheVersion, packet, now, now.Add(ttl)}
	cache.entries[key] = entry
	cache.bytes += len(packet) + len(key)
	if cache.store != nil {
		err := cache.store.SetCBORBounded(Prefix+key, Prefix, entry, entry.ExpiresAt, cache.maxEntries, cache.maxBytes)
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
	return dns.AnswerTTL(message, negativeLimit)
}

// ResponseError maps unsuccessful DNS response codes to lookup errors.
func ResponseError(message *dnsmessage.Message) error {
	if message == nil {
		return ErrCorrupt
	}
	questionName := ""
	if len(message.Questions) > 0 {
		questionName = message.Questions[0].Name.String()
	}
	switch message.RCode {
	case dnsmessage.RCodeSuccess:
		return nil
	case dnsmessage.RCodeNameError:
		return &net.DNSError{Err: "no such host", Name: questionName, IsNotFound: true}
	case dnsmessage.RCodeFormatError, dnsmessage.RCodeServerFailure, dnsmessage.RCodeNotImplemented, dnsmessage.RCodeRefused:
		// Treat other defined and unknown response codes alike.
	}
	return &net.DNSError{Err: fmt.Sprintf("DNS response code %d", message.RCode), Name: questionName, IsTemporary: true}
}

// ResolveDNS resolves an IN question, sharing cache misses with other callers.
func (r *Resolver) ResolveDNS(ctx context.Context, question dnsmessage.Question) (*dnsmessage.Message, error) {
	if r == nil || r.Cache == nil {
		return nil, errors.New("DNS resolver requires a cache")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the resolver's exact cancellation sentinels.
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
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the resolver's exact cancellation sentinels.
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
	message *dnsmessage.Message
	err     error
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
	message, err := Exchange(attempt, server, question, r.Dial)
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
	return wireOutcome{message: message, err: err}
}

func (r *Resolver) lookupWireTiers(ctx context.Context, question dnsmessage.Question) (*dnsmessage.Message, error) {
	if r.Plan == nil {
		return nil, &net.DNSError{Err: "no DNS servers configured", IsTemporary: true}
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	preferred, fallback := r.Plan(question.Name.String())
	targets := wireTargets(preferred, fallback, r.Fallback)
	var winner *dnsmessage.Message
	var failures []error
	err := race(ctx, targets, concurrentServers, func(job wireTarget) time.Time { return job.ready },
		func(work context.Context, job wireTarget) wireOutcome {
			return r.attemptWire(work, question, job.server)
		}, func(result wireOutcome) bool {
			if result.err == nil {
				winner = result.message
				return true
			}
			failures = append(failures, result.err)
			return false
		})
	if err != nil {
		return nil, err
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
	return dns.Exchange(ctx, server, question, dial) //nolint:wrapcheck // Preserve the wire error for health feedback.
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
	slices.SortStableFunc(records, func(left, right *net.SRV) int { return cmp.Compare(left.Priority, right.Priority) })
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
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if address := net.ParseIP(name); address != nil {
		return []string{address.String()}, ctx.Err() //nolint:wrapcheck // Preserve the resolver's exact cancellation sentinels.
	}
	var addresses []string
	var failures []error
	for _, kind := range [2]dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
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
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the resolver's exact cancellation sentinels.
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
		builder.Grow(ipv6PTRLen)
		for _, i := range slices.Backward(ip) {
			fmt.Fprintf(&builder, "%x.%x.", i&15, i>>4)
		}
		builder.WriteString("ip6.arpa.")
		name = builder.String()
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
