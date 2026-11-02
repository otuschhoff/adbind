package dnsclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/dnswire"
	"github.com/otuschhoff/adbind/ad/internal/flight"
	"github.com/otuschhoff/adbind/ad/observe"
	"golang.org/x/net/dns/dnsmessage"
)

const Prefix = "dns:wire:v1:"

const (
	queryTimeout      = 5 * time.Second
	attemptTimeout    = 2 * time.Second
	maxTierServers    = 32
	concurrentServers = 4
	maxAliases        = 8
)

const (
	DefaultCacheMaxEntries = 4096
	DefaultCacheMaxBytes   = 16 << 20
	MinCacheEntries        = 1
	MaxCacheEntries        = 1000000
	MinCacheBytes          = 4096
	MaxCacheBytes          = 1 << 30
)

type Entry struct {
	Version   int
	Packet    []byte
	StoredAt  time.Time
	ExpiresAt time.Time
}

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

func Key(name string, kind dnsmessage.Type) string {
	return strings.ToLower(ensureTrailingDot(strings.TrimSpace(name))) + ":" + strconv.Itoa(int(kind))
}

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

func (cache *Cache) Get(key string, negativeLimits ...time.Duration) (*dnsmessage.Message, bool) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	entry, found := cache.entries[key]
	fromDisk := !found && cache.store != nil && !cache.diskReadDisabled
	if fromDisk {
		var err error
		found, err = cache.store.GetJSON(Prefix+key, &entry)
		if err != nil {
			cache.reportError("read", err)
			return nil, false
		}
	}
	corruptMiss := func() (*dnsmessage.Message, bool) {
		if fromDisk {
			cache.reportError("read", ErrCorrupt)
		}
		return nil, false
	}
	if found && (entry.Version != 1 || entry.StoredAt.IsZero() || entry.ExpiresAt.IsZero()) {
		return corruptMiss()
	}
	if !found || len(entry.Packet)+len(key) > cache.maxBytes || !cache.now().Before(entry.ExpiresAt) {
		if prior, exists := cache.entries[key]; exists {
			cache.bytes -= len(prior.Packet) + len(key)
			delete(cache.entries, key)
		}
		return nil, false
	}
	var message dnsmessage.Message
	if err := message.Unpack(entry.Packet); err != nil {
		return corruptMiss()
	}
	negativeLimit := time.Duration(^uint32(0)) * time.Second
	if len(negativeLimits) > 0 {
		negativeLimit = negativeLimits[0]
	}
	if !message.Response || message.Truncated || message.OpCode != 0 || len(message.Questions) != 1 || message.Questions[0].Class != dnsmessage.ClassINET || Key(message.Questions[0].Name.String(), message.Questions[0].Type) != key || entry.StoredAt.After(cache.now()) || !entry.ExpiresAt.After(entry.StoredAt) || entry.ExpiresAt.After(entry.StoredAt.Add(TTL(&message, negativeLimit))) {
		return corruptMiss()
	}
	owner := message.Questions[0].Name.String()
	for _, answer := range message.Answers {
		if answer.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(answer.Header.Name.String(), owner) {
			return corruptMiss()
		}
		if cname, ok := answer.Body.(*dnsmessage.CNAMEResource); ok {
			owner = cname.CNAME.String()
		} else if answer.Header.Type != message.Questions[0].Type {
			return corruptMiss()
		}
	}
	elapsed := uint32(cache.now().Sub(entry.StoredAt) / time.Second)
	for _, section := range [][]dnsmessage.Resource{message.Answers, message.Authorities, message.Additionals} {
		for index := range section {
			if section[index].Header.TTL > elapsed {
				section[index].Header.TTL -= elapsed
			} else {
				section[index].Header.TTL = 0
			}
		}
	}
	return &message, true
}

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
	if old, found := cache.entries[key]; found {
		cache.bytes -= len(old.Packet) + len(key)
		delete(cache.entries, key)
	}
	for len(cache.entries) >= cache.maxEntries || cache.bytes+len(packet)+len(key) > cache.maxBytes {
		var oldest string
		for candidate, entry := range cache.entries {
			if oldest == "" || entry.StoredAt.Before(cache.entries[oldest].StoredAt) {
				oldest = candidate
			}
		}
		if oldest == "" {
			return
		}
		cache.bytes -= len(cache.entries[oldest].Packet) + len(oldest)
		delete(cache.entries, oldest)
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

func TTL(message *dnsmessage.Message, negativeLimit time.Duration) time.Duration {
	if len(message.Questions) != 1 {
		return 0
	}
	minimum := uint32(^uint32(0))
	positive := false
	for _, record := range message.Answers {
		if len(message.Questions) > 0 && record.Header.Type == message.Questions[0].Type {
			positive = true
		}
		if record.Header.TTL < minimum {
			minimum = record.Header.TTL
		}
	}
	if message.RCode == dnsmessage.RCodeSuccess && positive {
		return time.Duration(minimum) * time.Second
	}
	if message.RCode != dnsmessage.RCodeSuccess && message.RCode != dnsmessage.RCodeNameError {
		return 0
	}
	var negative uint32
	for _, record := range message.Authorities {
		if soa, ok := record.Body.(*dnsmessage.SOAResource); ok {
			zone := strings.ToLower(record.Header.Name.String())
			query := strings.ToLower(message.Questions[0].Name.String())
			for _, answer := range message.Answers {
				if cname, ok := answer.Body.(*dnsmessage.CNAMEResource); ok {
					query = strings.ToLower(cname.CNAME.String())
				}
			}
			if zone != "." && query != zone && !strings.HasSuffix(query, "."+zone) {
				continue
			}
			negative = record.Header.TTL
			if soa.MinTTL < negative {
				negative = soa.MinTTL
			}
			break
		}
	}
	if minimum < negative {
		negative = minimum
	}
	ttl := time.Duration(negative) * time.Second
	if negativeLimit <= 0 {
		return 0
	}
	if ttl > negativeLimit {
		ttl = negativeLimit
	}
	return ttl
}

func ResponseError(message *dnsmessage.Message) error {
	switch message.RCode {
	case dnsmessage.RCodeSuccess:
		return nil
	case dnsmessage.RCodeNameError:
		return &net.DNSError{Err: "no such host", Name: message.Questions[0].Name.String(), IsNotFound: true}
	default:
		return &net.DNSError{Err: fmt.Sprintf("DNS response code %d", message.RCode), Name: message.Questions[0].Name.String(), IsTemporary: true}
	}
}

func (r *Resolver) ResolveDNS(ctx context.Context, question dnsmessage.Question) (answer *dnsmessage.Message, resultErr error) {
	ctx, observed := r.Hooks.StartOperation(ctx, "dns_resolve")
	defer func() { observed(resultErr) }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if question.Class != dnsmessage.ClassINET {
		return nil, &net.DNSError{Err: "unsupported DNS class", IsTemporary: true}
	}
	key := Key(question.Name.String(), question.Type)
	r.metric("request")
	if message, found := r.Cache.Get(key, r.NegativeTTL); found {
		r.metric("hit")
		return message, nil
	}
	r.metric("miss")
	r.Cache.mu.Lock()
	epoch := r.Cache.epoch
	r.Cache.mu.Unlock()
	result, err, _ := r.Cache.flights.Do(ctx, key+":"+strconv.FormatUint(epoch, 10), func(work context.Context) (interface{}, error) {
		if message, found := r.Cache.Get(key, r.NegativeTTL); found {
			return message.Pack()
		}
		name, err := dnsmessage.NewName(strings.ToLower(question.Name.String()))
		if err != nil {
			return nil, err
		}
		question.Name = name
		message, err := r.lookupWireTiers(work, question)
		if err != nil {
			return nil, err
		}
		if work.Err() != nil {
			return nil, work.Err()
		}
		ttl := TTL(message, r.NegativeTTL)
		positive := false
		for _, answer := range message.Answers {
			if answer.Header.Type == question.Type {
				positive = true
			}
		}
		if !positive {
			for index := range message.Authorities {
				if message.Authorities[index].Header.Type == dnsmessage.TypeSOA && message.Authorities[index].Header.TTL > uint32(ttl/time.Second) {
					message.Authorities[index].Header.TTL = uint32(ttl / time.Second)
				}
			}
		}
		r.Cache.Put(key, message, ttl, epoch)
		return message.Pack()
	})
	if err != nil {
		return nil, err
	}
	packet := result.([]byte)
	var copy dnsmessage.Message
	if err := copy.Unpack(packet); err != nil {
		return nil, err
	}
	return &copy, nil
}

func (r *Resolver) lookupWireTiers(ctx context.Context, question dnsmessage.Question) (*dnsmessage.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	preferred, fallback := r.Plan(question.Name.String())
	if len(preferred) > maxTierServers {
		preferred = preferred[:maxTierServers]
	}
	if len(fallback) > maxTierServers {
		fallback = fallback[:maxTierServers]
	}
	type target struct {
		server string
		ready  time.Time
	}
	type outcome struct {
		message   *dnsmessage.Message
		err       error
		exchanges []completedExchange
	}
	targets := make([]target, 0, len(preferred)+len(fallback))
	ready := time.Now().Add(r.Fallback)
	for index := 0; index < max(len(preferred), len(fallback)); index++ {
		if index < len(preferred) {
			targets = append(targets, target{server: preferred[index]})
		}
		if index < len(fallback) {
			job := target{server: fallback[index]}
			if r.Fallback > 0 {
				job.ready = ready
			}
			targets = append(targets, job)
		}
	}
	var winner *dnsmessage.Message
	var failures []error
	err := dnswire.Race(ctx, targets, concurrentServers, func(job target) time.Time { return job.ready },
		func(work context.Context, job target) outcome {
			complete, admitted := r.beginAttempt(question.Name.String(), job.server)
			if !admitted {
				return outcome{err: &net.DNSError{Err: "DNS endpoint in backoff", IsTemporary: true}}
			}
			attempt, stop := context.WithTimeout(work, attemptTimeout)
			var exchanges []completedExchange
			message, err := exchange(dnswire.WithHooks(attempt, r.Hooks), job.server, question, r.Dial, func(event completedExchange) {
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
			return outcome{message: message, err: err, exchanges: exchanges}
		}, func(result outcome) bool {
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

func Exchange(ctx context.Context, server string, question dnsmessage.Question, dial Dial) (*dnsmessage.Message, error) {
	return exchange(ctx, server, question, dial, nil)
}

type completedExchange struct {
	event   observe.ExchangeEvent
	started time.Time
}

func exchange(ctx context.Context, server string, question dnsmessage.Question, dial Dial, completed func(completedExchange)) (*dnsmessage.Message, error) {
	original := question
	visited := make(map[string]bool)
	var chain []dnsmessage.Resource
	authoritative := true
	for step := 0; step < maxAliases; step++ {
		current := strings.ToLower(question.Name.String())
		if visited[current] {
			return nil, &net.DNSError{Err: "CNAME loop", IsTemporary: true}
		}
		visited[current] = true
		started := time.Now()
		message, peer, err := dnswire.ExchangeWithPeer(ctx, Endpoint(server, "53"), question, dnswire.Dial(dial), dnswire.Limits{})
		if err != nil {
			return nil, err
		}
		if completed != nil {
			completed(completedExchange{event: observe.ExchangeEvent{Protocol: "dns", Request: question.Type.String(),
				Server: Endpoint(server, "53"), Address: peer.Address, Transport: peer.Transport}, started: started})
		}
		authoritative = authoritative && message.Authoritative
		message.Authoritative = authoritative
		message.AuthenticData = false
		for depth := 0; depth < maxAliases; depth++ {
			var cname *dnsmessage.Resource
			records, aliases := dnswire.Answers(message, current, question.Type)
			if len(aliases) > 1 {
				return nil, &net.DNSError{Err: "ambiguous CNAME", IsTemporary: true}
			}
			if len(aliases) == 1 {
				cname = &aliases[0]
			}
			if len(records) > 0 || cname == nil {
				message.Answers = append(chain, records...)
				message.Questions = []dnsmessage.Question{original}
				message.Additionals = nil
				if len(records) > 0 || len(chain) == 0 || message.RCode != dnsmessage.RCodeSuccess || current == strings.ToLower(question.Name.String()) {
					return message, nil
				}
				question.Name, err = dnsmessage.NewName(current)
				if err != nil {
					return nil, err
				}
				break
			}
			chain = append(chain, *cname)
			current = strings.ToLower(cname.Body.(*dnsmessage.CNAMEResource).CNAME.String())
			if visited[current] {
				return nil, &net.DNSError{Err: "CNAME loop", IsTemporary: true}
			}
			visited[current] = true
			if len(chain) >= maxAliases {
				return nil, &net.DNSError{Err: "CNAME chain too long", IsTemporary: true}
			}
		}
		delete(visited, strings.ToLower(question.Name.String()))
	}
	return nil, &net.DNSError{Err: "CNAME chain too long", IsTemporary: true}
}

func exchangeOnce(ctx context.Context, server string, question dnsmessage.Question, dial Dial) (*dnsmessage.Message, error) {
	return dnswire.Exchange(ctx, Endpoint(server, "53"), question, dnswire.Dial(dial), dnswire.Limits{})
}

func (r *Resolver) LookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	message, err := r.ResolveName(ctx, name, dnsmessage.TypeSRV)
	if err != nil {
		return "", nil, err
	}
	if err := ResponseError(message); err != nil {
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

func (r *Resolver) ResolveName(ctx context.Context, name string, kind dnsmessage.Type) (*dnsmessage.Message, error) {
	normalized, err := dnsmessage.NewName(strings.ToLower(ensureTrailingDot(strings.TrimSpace(name))))
	if err != nil {
		return nil, err
	}
	return r.ResolveDNS(ctx, dnsmessage.Question{Name: normalized, Type: kind, Class: dnsmessage.ClassINET})
}

func (r *Resolver) LookupHost(ctx context.Context, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if address := net.ParseIP(name); address != nil {
		return []string{address.String()}, ctx.Err()
	}
	var addresses []string
	var failures []error
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		message, err := r.ResolveName(ctx, name, kind)
		if err == nil {
			err = ResponseError(message)
		}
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
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(addresses) > 0 {
		return addresses, nil
	}
	if len(failures) > 0 {
		return nil, errors.Join(failures...)
	}
	return nil, &net.DNSError{Err: "no address data", Name: name, IsNotFound: true}
}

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
	message, err := r.ResolveName(ctx, name, dnsmessage.TypePTR)
	if err != nil {
		return nil, err
	}
	if err := ResponseError(message); err != nil {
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
