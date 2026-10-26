package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/stats"
	"golang.org/x/net/dns/dnsmessage"
)

const wirePrefix = "dns:wire:v1:"

const (
	DefaultCacheMaxEntries = 4096
	DefaultCacheMaxBytes   = 16 << 20
	MinCacheEntries        = 1
	MaxCacheEntries        = 1000000
	MinCacheBytes          = 4096
	MaxCacheBytes          = 1 << 30
)

type wireLimits struct{ entries, bytes int }

var configuredWireLimits atomic.Pointer[wireLimits]

func ConfigureCacheLimits(entries, bytes int) error {
	if entries == 0 {
		entries = DefaultCacheMaxEntries
	}
	if bytes == 0 {
		bytes = DefaultCacheMaxBytes
	}
	if entries < MinCacheEntries || entries > MaxCacheEntries || bytes < MinCacheBytes || bytes > MaxCacheBytes {
		return fmt.Errorf("invalid DNS cache limits")
	}
	configuredWireLimits.Store(&wireLimits{entries, bytes})
	return nil
}

type wireEntry struct {
	Version   int
	Packet    []byte
	StoredAt  time.Time
	ExpiresAt time.Time
}

type wireCache struct {
	epoch                uint64
	mu                   sync.Mutex
	entries              map[string]wireEntry
	bytes                int
	maxEntries, maxBytes int
	now                  func() time.Time
	store                *persist.Store
	diskReadDisabled     bool
	flights              netutil.Flights
}

func newWireCache(store *persist.Store) *wireCache {
	cache := &wireCache{entries: make(map[string]wireEntry), maxEntries: DefaultCacheMaxEntries, maxBytes: DefaultCacheMaxBytes, now: time.Now, store: store}
	if limits := configuredWireLimits.Load(); limits != nil {
		cache.maxEntries, cache.maxBytes = limits.entries, limits.bytes
	}
	return cache
}

func wireKey(name string, kind dnsmessage.Type) string {
	return strings.ToLower(ensureTrailingDot(strings.TrimSpace(name))) + ":" + strconv.Itoa(int(kind))
}

func (cache *wireCache) removeName(name string) {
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
		err := cache.store.DeletePrefix(wirePrefix + prefix)
		if err != nil {
			// Failed invalidation cannot resurrect old disk entries in this cache.
			cache.diskReadDisabled = true
			persist.ReportFailure(persist.DNSWire, persist.Delete, err)
		}
	}
}

func (cache *wireCache) get(key string, negativeLimits ...time.Duration) (*dnsmessage.Message, bool) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	entry, found := cache.entries[key]
	fromDisk := !found && cache.store != nil && !cache.diskReadDisabled
	if fromDisk {
		var err error
		found, err = cache.store.GetJSON(wirePrefix+key, &entry)
		if err != nil {
			persist.ReportFailure(persist.DNSWire, persist.Read, err)
			return nil, false
		}
	}
	corruptMiss := func() (*dnsmessage.Message, bool) {
		if fromDisk {
			persist.ReportFailure(persist.DNSWire, persist.Read, persist.ErrCorrupt)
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
	if !message.Header.Response || message.Header.Truncated || message.Header.OpCode != 0 || len(message.Questions) != 1 || message.Questions[0].Class != dnsmessage.ClassINET || wireKey(message.Questions[0].Name.String(), message.Questions[0].Type) != key || entry.StoredAt.After(cache.now()) || !entry.ExpiresAt.After(entry.StoredAt) || entry.ExpiresAt.After(entry.StoredAt.Add(wireTTL(&message, negativeLimit))) {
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

func (cache *wireCache) put(key string, message *dnsmessage.Message, ttl time.Duration, generation ...uint64) {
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
	entry := wireEntry{1, packet, now, now.Add(ttl)}
	cache.entries[key] = entry
	cache.bytes += len(packet) + len(key)
	if cache.store != nil {
		err := cache.store.SetJSONBounded(wirePrefix+key, wirePrefix, entry, entry.ExpiresAt, cache.maxEntries, cache.maxBytes)
		if err != nil {
			cache.diskReadDisabled = true
			persist.ReportFailure(persist.DNSWire, persist.Write, err)
		}
	}
}

func wireTTL(message *dnsmessage.Message, negativeLimit time.Duration) time.Duration {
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
	if message.Header.RCode == dnsmessage.RCodeSuccess && positive {
		return time.Duration(minimum) * time.Second
	}
	if message.Header.RCode != dnsmessage.RCodeSuccess && message.Header.RCode != dnsmessage.RCodeNameError {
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

func wireError(message *dnsmessage.Message) error {
	switch message.Header.RCode {
	case dnsmessage.RCodeSuccess:
		return nil
	case dnsmessage.RCodeNameError:
		return &net.DNSError{Err: "no such host", Name: message.Questions[0].Name.String(), IsNotFound: true}
	default:
		return &net.DNSError{Err: fmt.Sprintf("DNS response code %d", message.Header.RCode), Name: message.Questions[0].Name.String(), IsTemporary: true}
	}
}

func (r *resolver) ResolveDNS(ctx context.Context, question dnsmessage.Question) (*dnsmessage.Message, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if question.Class != dnsmessage.ClassINET {
		return nil, &net.DNSError{Err: "unsupported DNS class", IsTemporary: true}
	}
	key := wireKey(question.Name.String(), question.Type)
	stats.IncDNS()
	if message, found := r.wire.get(key, r.negTTL); found {
		stats.IncDNSCacheHit()
		return message, nil
	}
	stats.IncDNSCacheMiss()
	r.wire.mu.Lock()
	epoch := r.wire.epoch
	r.wire.mu.Unlock()
	result, err, _ := r.wire.flights.Do(ctx, key+":"+strconv.FormatUint(epoch, 10), func(work context.Context) (interface{}, error) {
		if message, found := r.wire.get(key, r.negTTL); found {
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
		ttl := wireTTL(message, r.negTTL)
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
		r.wire.put(key, message, ttl, epoch)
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

func (r *resolver) lookupWireTiers(ctx context.Context, question dnsmessage.Question) (*dnsmessage.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	domain := extractDomainFromHostname(question.Name.String())
	if question.Type == dnsmessage.TypeSRV {
		domain = extractDomainFromService(question.Name.String())
	}
	preferred, fallback, _ := r.tiers.LookupPlanWithReason(domain)
	preferred = filterDialableDNSServers(preferred)
	fallback = filterDialableDNSServers(fallback)
	if len(preferred) > 32 {
		preferred = preferred[:32]
	}
	if len(fallback) > 32 {
		fallback = fallback[:32]
	}
	type outcome struct {
		message *dnsmessage.Message
		err     error
	}
	results := make(chan outcome, len(preferred)+len(fallback))
	semaphore := make(chan struct{}, 4)
	for tier, servers := range [][]string{preferred, fallback} {
		for _, address := range servers {
			server, delayed := address, tier == 1
			workers.Add(1)
			go func() {
				defer workers.Done()
				if delayed && r.fallback > 0 {
					timer := time.NewTimer(r.fallback)
					defer timer.Stop()
					select {
					case <-timer.C:
					case <-ctx.Done():
						return
					}
				}
				select {
				case semaphore <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-semaphore }()
				complete, admitted := beginDNSAttempt(question.Name.String(), server)
				if !admitted {
					results <- outcome{err: &net.DNSError{Err: "DNS endpoint in backoff", IsTemporary: true}}
					return
				}
				attempt, stop := context.WithTimeout(ctx, 2*time.Second)
				message, err := exchangeWire(attempt, server, question)
				stop()
				feedback := err
				if err == nil {
					feedback = wireError(message)
				}
				if ctx.Err() != nil {
					feedback = context.Canceled
				}
				complete(feedback)
				if err == nil && message.Header.RCode != dnsmessage.RCodeSuccess && message.Header.RCode != dnsmessage.RCodeNameError {
					err = feedback
				}
				results <- outcome{message, err}
			}()
		}
	}
	var failures []error
	for count := 0; count < len(preferred)+len(fallback); count++ {
		select {
		case result := <-results:
			if result.err == nil {
				return result.message, nil
			}
			failures = append(failures, result.err)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if len(failures) == 0 {
		return nil, &net.DNSError{Err: "no DNS servers configured", IsTemporary: true}
	}
	return nil, errors.Join(failures...)
}

func exchangeWire(ctx context.Context, server string, question dnsmessage.Question) (*dnsmessage.Message, error) {
	original := question
	visited := make(map[string]bool)
	var chain []dnsmessage.Resource
	authoritative := true
	for step := 0; step < 8; step++ {
		current := strings.ToLower(question.Name.String())
		if visited[current] {
			return nil, &net.DNSError{Err: "CNAME loop", IsTemporary: true}
		}
		visited[current] = true
		message, err := exchangeWireOnce(ctx, server, question)
		if err != nil {
			return nil, err
		}
		authoritative = authoritative && message.Header.Authoritative
		message.Header.Authoritative = authoritative
		message.Header.AuthenticData = false
		for depth := 0; depth < 8; depth++ {
			var cname *dnsmessage.Resource
			var records []dnsmessage.Resource
			for _, resource := range message.Answers {
				if resource.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(resource.Header.Name.String(), current) {
					continue
				}
				if resource.Header.Type == question.Type {
					records = append(records, resource)
				}
				if resource.Header.Type == dnsmessage.TypeCNAME {
					copy := resource
					if cname != nil {
						return nil, &net.DNSError{Err: "ambiguous CNAME", IsTemporary: true}
					}
					cname = &copy
				}
			}
			if len(records) > 0 || cname == nil {
				message.Answers = append(chain, records...)
				message.Questions = []dnsmessage.Question{original}
				message.Additionals = nil
				if len(records) > 0 || len(chain) == 0 || message.Header.RCode != dnsmessage.RCodeSuccess || current == strings.ToLower(question.Name.String()) {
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
			if len(chain) >= 8 {
				return nil, &net.DNSError{Err: "CNAME chain too long", IsTemporary: true}
			}
		}
		delete(visited, strings.ToLower(question.Name.String()))
	}
	return nil, &net.DNSError{Err: "CNAME chain too long", IsTemporary: true}
}

func exchangeWireOnce(ctx context.Context, server string, question dnsmessage.Question) (*dnsmessage.Message, error) {
	var random [2]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	request := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(random[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{question}}
	packet, err := request.Pack()
	if err != nil {
		return nil, err
	}
	for _, transport := range []string{"udp", "tcp"} {
		dialer := net.Dialer{Timeout: 2 * time.Second, Control: netutil.GuardLocalProxyDial}
		conn, err := dialer.DialContext(ctx, transport, normalizeDNSServerEndpoint(server, "53"))
		if err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		deadline, _ := ctx.Deadline()
		conn.SetDeadline(deadline)
		response, err := func() ([]byte, error) {
			defer conn.Close()
			if transport == "tcp" {
				frame := make([]byte, 2+len(packet))
				binary.BigEndian.PutUint16(frame, uint16(len(packet)))
				copy(frame[2:], packet)
				if _, err := conn.Write(frame); err != nil {
					return nil, err
				}
				var length [2]byte
				if _, err := io.ReadFull(conn, length[:]); err != nil {
					return nil, err
				}
				body := make([]byte, int(binary.BigEndian.Uint16(length[:])))
				_, err := io.ReadFull(conn, body)
				return body, err
			}
			if _, err := conn.Write(packet); err != nil {
				return nil, err
			}
			body := make([]byte, 65535)
			length, err := conn.Read(body)
			return body[:length], err
		}()
		stop()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, err
		}
		if transport == "udp" {
			var parser dnsmessage.Parser
			header, err := parser.Start(response)
			if err != nil {
				return nil, err
			}
			if header.Truncated {
				actual, err := parser.Question()
				if err != nil || !header.Response || header.ID != request.Header.ID || header.OpCode != 0 || actual.Type != question.Type || actual.Class != question.Class || !strings.EqualFold(actual.Name.String(), question.Name.String()) {
					return nil, &net.DNSError{Err: "mismatched truncated DNS response", IsTemporary: true}
				}
				if _, err := parser.Question(); err != dnsmessage.ErrSectionDone {
					return nil, &net.DNSError{Err: "invalid truncated DNS questions", IsTemporary: true}
				}
				continue
			}
		}
		var message dnsmessage.Message
		if err := message.Unpack(response); err != nil {
			return nil, err
		}
		if !message.Header.Response || message.Header.ID != request.Header.ID || message.Header.OpCode != 0 || len(message.Questions) != 1 || message.Questions[0].Type != question.Type || message.Questions[0].Class != question.Class || !strings.EqualFold(message.Questions[0].Name.String(), question.Name.String()) {
			return nil, &net.DNSError{Err: "mismatched DNS response", IsTemporary: true}
		}
		if message.Header.Truncated {
			if transport == "udp" {
				continue
			}
			return nil, &net.DNSError{Err: "truncated TCP DNS response", IsTemporary: true}
		}
		return &message, nil
	}
	return nil, &net.DNSError{Err: "no DNS response", IsTemporary: true}
}

func (r *resolver) lookupWireSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	message, err := r.resolveName(ctx, name, dnsmessage.TypeSRV)
	if err != nil {
		return "", nil, err
	}
	if err := wireError(message); err != nil {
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

func (r *resolver) resolveName(ctx context.Context, name string, kind dnsmessage.Type) (*dnsmessage.Message, error) {
	normalized, err := dnsmessage.NewName(strings.ToLower(ensureTrailingDot(strings.TrimSpace(name))))
	if err != nil {
		return nil, err
	}
	return r.ResolveDNS(ctx, dnsmessage.Question{Name: normalized, Type: kind, Class: dnsmessage.ClassINET})
}

func (r *resolver) lookupWireHost(ctx context.Context, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if address := net.ParseIP(name); address != nil {
		return []string{address.String()}, ctx.Err()
	}
	var addresses []string
	var failures []error
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		message, err := r.resolveName(ctx, name, kind)
		if err == nil {
			err = wireError(message)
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

func (r *resolver) lookupWireAddr(ctx context.Context, address string) ([]string, error) {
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
	message, err := r.resolveName(ctx, name, dnsmessage.TypePTR)
	if err != nil {
		return nil, err
	}
	if err := wireError(message); err != nil {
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
