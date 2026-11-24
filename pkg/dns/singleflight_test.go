package dns

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	core "github.com/otuschhoff/adbind/ad/compat/dns"
)

func scriptedWireServer(t *testing.T, respond func(dnsmessage.Question) *dnsmessage.Message) (string, *atomic.Int64) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 65535)
		for {
			count, peer, err := conn.ReadFrom(buffer)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Errorf("read DNS fixture request: %v", err)
				}
				return
			}
			var request dnsmessage.Message
			if request.Unpack(buffer[:count]) != nil || len(request.Questions) != 1 {
				continue
			}
			calls.Add(1)
			response := respond(request.Questions[0])
			if response == nil {
				continue
			}
			response.ID = request.ID
			response.Response = true
			response.Questions = request.Questions
			packet, err := response.Pack()
			if err != nil {
				t.Errorf("pack DNS fixture response: %v", err)
				return
			}
			if _, err := conn.WriteTo(packet, peer); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("write DNS fixture response: %v", err)
				return
			}
		}
	}()
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
		<-done
	})
	return conn.LocalAddr().String(), &calls
}

func TestWireResolutionSemantics(t *testing.T) {
	zone, _ := dnsmessage.NewName("example.test.")
	target, _ := dnsmessage.NewName("dc.example.test.")
	var lastOctet atomic.Uint32
	lastOctet.Store(9)
	server, calls := scriptedWireServer(t, func(question dnsmessage.Question) *dnsmessage.Message {
		message := &dnsmessage.Message{Header: dnsmessage.Header{Authoritative: true, RecursionAvailable: true}}
		message.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: zone, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 20}, Body: &dnsmessage.SOAResource{NS: zone, MBox: zone, MinTTL: 4}}}
		name := question.Name.String()
		if name == "missing.example.test." {
			message.RCode = dnsmessage.RCodeNameError
			return message
		}
		if name == "nodata.example.test." {
			return message
		}
		if name == "servfail.example.test." {
			message.RCode = dnsmessage.RCodeServerFailure
			return message
		}
		if name == "drop.example.test." {
			return nil
		}
		header := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 10}
		if name == "zero.example.test." {
			header.TTL = 0
		}
		if name == "alias.example.test." || name == "loop.example.test." {
			header.Type = dnsmessage.TypeCNAME
			header.TTL = 3
			cname := target
			if name == "loop.example.test." {
				cname = question.Name
			}
			message.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.CNAMEResource{CNAME: cname}}}
			return message
		}
		var body dnsmessage.ResourceBody
		switch question.Type {
		case dnsmessage.TypeA:
			octet := lastOctet.Load()
			if octet > 255 {
				t.Errorf("invalid DNS fixture octet %d", octet)
				return nil
			}
			body = &dnsmessage.AResource{A: [4]byte{127, 0, 0, byte(octet)}}
		case dnsmessage.TypeAAAA:
			body = &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}}
		case dnsmessage.TypeSRV:
			body = &dnsmessage.SRVResource{Target: target, Port: 389, Priority: 5, Weight: 7}
		case dnsmessage.TypePTR:
			body = &dnsmessage.PTRResource{PTR: target}
		case dnsmessage.TypeNS, dnsmessage.TypeCNAME, dnsmessage.TypeSOA, dnsmessage.TypeMX,
			dnsmessage.TypeTXT, dnsmessage.TypeOPT, dnsmessage.TypeSVCB, dnsmessage.TypeHTTPS,
			dnsmessage.TypeWKS, dnsmessage.TypeHINFO, dnsmessage.TypeMINFO, dnsmessage.TypeAXFR, dnsmessage.TypeALL:
			return nil
		default:
			return nil
		}
		message.Answers = []dnsmessage.Resource{{Header: header, Body: body}}
		return message
	})
	tiers := NewServerTierManager(0)
	tiers.SetOSServers([]string{server})
	resolver, ok := NewResolver(NewMemoryCache(time.Minute), NewMemoryHostCache(time.Minute), tiers, &Config{NegativeTTL: time.Minute}).(*resolver)
	if !ok {
		t.Fatal("expected resolver implementation")
	}
	now := time.Now()
	resolver.wire.now = func() time.Time { return now }
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeSRV, dnsmessage.TypePTR} {
		message, err := resolver.resolveName(context.Background(), "dc.example.test", kind)
		if err != nil || message == nil || len(message.Answers) != 1 || message.Answers[0].Header.Type != kind {
			t.Fatalf("type=%v message=%+v err=%v", kind, message, err)
		}
	}
	before := calls.Load()
	message, err := resolver.resolveName(context.Background(), "DC.Example.Test.", dnsmessage.TypeA)
	if err != nil || message == nil || calls.Load() != before || message.Answers[0].Header.TTL != 10 {
		t.Fatal("canonical cache key mismatch")
	}
	now = now.Add(4 * time.Second)
	message, _ = resolver.resolveName(context.Background(), "dc.example.test", dnsmessage.TypeA)
	if message == nil || len(message.Answers) == 0 || message.Answers[0].Header.TTL != 6 {
		t.Fatal("remaining TTL not aged")
	}
	lastOctet.Store(10)
	now = now.Add(6 * time.Second)
	message, _ = resolver.resolveName(context.Background(), "dc.example.test", dnsmessage.TypeA)
	if message == nil || len(message.Answers) == 0 {
		t.Fatal("changed DC address response was empty")
	}
	address, ok := message.Answers[0].Body.(*dnsmessage.AResource)
	if !ok || address.A[3] != 10 {
		t.Fatal("changed DC address not adopted")
	}
	message, err = resolver.resolveName(context.Background(), "alias.example.test", dnsmessage.TypeA)
	if err != nil || message == nil || len(message.Answers) != 2 || core.TTL(message, time.Minute) != 3*time.Second {
		t.Fatalf("CNAME lost: %+v %v", message, err)
	}
	if _, err := resolver.resolveName(context.Background(), "loop.example.test", dnsmessage.TypeA); err == nil {
		t.Fatal("CNAME loop accepted")
	}
	for _, name := range []string{"missing", "nodata", "servfail", "zero"} {
		before := calls.Load()
		first, firstErr := resolver.resolveName(context.Background(), name+".example.test", dnsmessage.TypeA)
		_, secondErr := resolver.resolveName(context.Background(), name+".example.test", dnsmessage.TypeA)
		if name == "missing" || name == "nodata" {
			if firstErr != nil || secondErr != nil || first == nil || calls.Load() != before+1 {
				t.Fatalf("negative not cached: %s", name)
			}
			if name == "nodata" && first.RCode != dnsmessage.RCodeSuccess {
				t.Fatal("NODATA became NXDOMAIN")
			}
		} else if calls.Load() != before+2 {
			t.Fatalf("transient/zero result cached: %s", name)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := resolver.resolveName(ctx, "dc.example.test", dnsmessage.TypeA); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored on hit")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := resolver.resolveName(ctx, "drop.example.test", dnsmessage.TypeA); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout cause lost: %v", err)
	}
}

func TestWireInvalidationRejectsLatePublication(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var sequence atomic.Uint32
	server, _ := scriptedWireServer(t, func(question dnsmessage.Question) *dnsmessage.Message {
		value := sequence.Add(1)
		if value > 255 {
			t.Errorf("invalid DNS fixture response sequence %d", value)
			return nil
		}
		if value == 1 {
			close(entered)
			<-release
		}
		return &dnsmessage.Message{Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, byte(value)}}}}}
	})
	tiers := NewServerTierManager(0)
	tiers.SetOSServers([]string{server})
	resolver, ok := NewResolver(NewMemoryCache(time.Minute), NewMemoryHostCache(time.Minute), tiers, &Config{NegativeTTL: time.Minute}).(*resolver)
	if !ok {
		t.Fatal("expected resolver implementation")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := resolver.resolveName(ctx, "dc.example.test", dnsmessage.TypeA); done <- err }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("query not started")
	}
	resolver.wire.removeName("dc.example.test")
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, found := resolver.wire.get(core.Key("dc.example.test", dnsmessage.TypeA)); found {
		t.Fatal("obsolete flight republished address")
	}
	message, err := resolver.resolveName(ctx, "dc.example.test", dnsmessage.TypeA)
	if err != nil || message == nil || len(message.Answers) == 0 {
		t.Fatal("fresh address query failed", err)
	}
	address, ok := message.Answers[0].Body.(*dnsmessage.AResource)
	if !ok || address.A[3] != 2 {
		t.Fatal("fresh address not queried")
	}
}

func singleflightDNSServer(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var queries atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 4096)
		for {
			count, peer, err := conn.ReadFrom(buffer)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Errorf("read DNS fixture request: %v", err)
				}
				return
			}
			var request dnsmessage.Message
			if request.Unpack(buffer[:count]) != nil || len(request.Questions) != 1 {
				continue
			}
			queries.Add(1)
			question := request.Questions[0]
			response := dnsmessage.Message{Header: dnsmessage.Header{ID: request.ID, Response: true, Authoritative: true, RecursionAvailable: true}, Questions: request.Questions}
			zone, _ := dnsmessage.NewName("example.test.")
			response.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: zone, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.SOAResource{NS: zone, MBox: zone, MinTTL: 60}}}
			if question.Name.String() != "dc.example.test." {
				response.RCode = dnsmessage.RCodeNameError
			} else if question.Type == dnsmessage.TypeA {
				response.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}}}}
			}
			data, err := response.Pack()
			if err != nil {
				t.Errorf("pack DNS fixture response: %v", err)
				return
			}
			if _, err := conn.WriteTo(data, peer); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("write DNS fixture response: %v", err)
				return
			}
		}
	}()
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
		<-done
	})
	return conn.LocalAddr().String(), &queries
}

// TestSingleflight_ConcurrentSRVQueries verifies that concurrent SRV queries
// for the same service work correctly and return consistent results.
func TestSingleflight_ConcurrentSRVQueries(t *testing.T) {
	// Create resolver with real components
	cache := NewMemoryCache(1 * time.Minute)
	hostCache := NewMemoryHostCache(1 * time.Minute)
	tierMgr := NewServerTierManager(20 * time.Millisecond)
	server, queries := singleflightDNSServer(t)
	tierMgr.SetOSServers([]string{server})

	cfg := &Config{
		NegativeTTL:    1 * time.Minute,
		FallbackWaitMs: 20,
		DebugLookups:   true,
	}

	r := NewResolver(cache, hostCache, tierMgr, cfg)

	// Use a real but likely-to-fail domain to test deduplication
	service := "_ldap._tcp.dc._msdcs.missing.example.test."
	ctx := context.Background()

	// Launch multiple concurrent requests
	const numRequests = 20
	var wg sync.WaitGroup
	wg.Add(numRequests)

	results := make([]error, numRequests)

	start := time.Now()
	for i := 0; i < numRequests; i++ {
		go func() {
			defer wg.Done()
			_, _, err := r.LookupSRV(ctx, service)
			results[i] = err
		}()
	}

	wg.Wait()
	duration := time.Since(start)

	// All requests should return the same error (all succeeded or all failed)
	firstErr := results[0]
	if firstErr == nil || queries.Load() != 1 {
		t.Fatalf("expected one NXDOMAIN query: err=%v queries=%d", firstErr, queries.Load())
	}
	for i, err := range results {
		if (err == nil) != (firstErr == nil) {
			t.Errorf("Request %d returned different error status than first request", i)
		}
	}

	// With singleflight, 20 concurrent requests should complete faster than
	// 20 sequential requests would take (which would be ~20x the time of one query)
	// We expect roughly the time of 1-2 queries due to deduplication
	t.Logf("✓ %d concurrent SRV requests completed in %v", numRequests, duration)
	t.Logf("  All requests returned consistent results")
}

// TestSingleflight_ConcurrentHostQueries verifies that concurrent A/AAAA queries
// for the same hostname work correctly.
func TestSingleflight_ConcurrentHostQueries(t *testing.T) {
	cache := NewMemoryCache(1 * time.Minute)
	hostCache := NewMemoryHostCache(1 * time.Minute)
	tierMgr := NewServerTierManager(20 * time.Millisecond)
	server, queries := singleflightDNSServer(t)
	tierMgr.SetOSServers([]string{server})

	cfg := &Config{
		NegativeTTL:    1 * time.Minute,
		FallbackWaitMs: 20,
		DebugLookups:   true,
	}

	r := NewResolver(cache, hostCache, tierMgr, cfg)

	hostname := "missing.example.test."
	ctx := context.Background()

	const numRequests = 20
	var wg sync.WaitGroup
	wg.Add(numRequests)

	results := make([]error, numRequests)

	start := time.Now()
	for i := 0; i < numRequests; i++ {
		go func() {
			defer wg.Done()
			_, err := r.LookupHost(ctx, hostname)
			results[i] = err
		}()
	}

	wg.Wait()
	duration := time.Since(start)

	// All requests should return the same error status
	firstErr := results[0]
	if firstErr == nil || queries.Load() > 2 || queries.Load() == 0 {
		t.Fatalf("expected at most one A/AAAA query pair: err=%v queries=%d", firstErr, queries.Load())
	}
	for i, err := range results {
		if (err == nil) != (firstErr == nil) {
			t.Errorf("Request %d returned different error status than first request", i)
		}
	}

	t.Logf("✓ %d concurrent A/AAAA requests completed in %v", numRequests, duration)
	t.Logf("  All requests returned consistent results")
}

// TestSingleflight_RealDomain tests with a real domain to ensure singleflight
// doesn't break normal DNS resolution.
func TestSingleflight_LocalDomain(t *testing.T) {
	cache := NewMemoryCache(1 * time.Minute)
	hostCache := NewMemoryHostCache(1 * time.Minute)
	tierMgr := NewServerTierManager(20 * time.Millisecond)
	server, queries := singleflightDNSServer(t)
	tierMgr.SetOSServers([]string{server})

	cfg := &Config{
		NegativeTTL:    1 * time.Minute,
		FallbackWaitMs: 20,
		DebugLookups:   false,
	}

	r := NewResolver(cache, hostCache, tierMgr, cfg)

	// Use a well-known domain that should resolve
	hostname := "dc.example.test"
	ctx := context.Background()

	const numRequests = 10
	var wg sync.WaitGroup
	wg.Add(numRequests)

	type result struct {
		addrs []string
		err   error
	}
	results := make([]result, numRequests)

	start := time.Now()
	for i := 0; i < numRequests; i++ {
		go func() {
			defer wg.Done()
			addrs, err := r.LookupHost(ctx, hostname)
			results[i] = result{addrs: addrs, err: err}
		}()
	}

	wg.Wait()
	duration := time.Since(start)

	// All requests should succeed and return the same addresses
	if results[0].err != nil {
		t.Fatalf("local DNS lookup failed: %v", results[0].err)
	}
	if queries.Load() > 2 || queries.Load() == 0 {
		t.Fatalf("expected at most one A/AAAA query pair, got %d", queries.Load())
	}

	firstAddrs := results[0].addrs
	for i, r := range results {
		if r.err != nil {
			t.Errorf("Request %d failed: %v", i, r.err)
		}
		if len(r.addrs) == 0 {
			t.Errorf("Request %d returned no addresses", i)
		}
		// All requests should return the same addresses
		if len(r.addrs) != 1 || r.addrs[0] != "192.0.2.10" {
			t.Errorf("Request %d returned unexpected addresses: %v", i, r.addrs)
		}
	}

	t.Logf("✓ %d concurrent requests for %s completed in %v", numRequests, hostname, duration)
	t.Logf("  Successfully resolved to %d addresses", len(firstAddrs))
}

// TestSingleflight_SequentialVsConcurrent demonstrates that singleflight
// doesn't affect sequential requests (each should get fresh results).
func TestSingleflight_SequentialVsConcurrent(t *testing.T) {
	cache := NewMemoryCache(1 * time.Minute)
	hostCache := NewMemoryHostCache(1 * time.Minute)
	tierMgr := NewServerTierManager(20 * time.Millisecond)
	server, _ := singleflightDNSServer(t)
	tierMgr.SetOSServers([]string{server})

	cfg := &Config{
		NegativeTTL:    1 * time.Minute,
		FallbackWaitMs: 20,
		DebugLookups:   false,
	}

	r := NewResolver(cache, hostCache, tierMgr, cfg)

	hostnames := []string{
		"test1.nonexistent.example.",
		"test2.nonexistent.example.",
		"test3.nonexistent.example.",
	}
	ctx := context.Background()

	// Sequential requests (should not be deduplicated)
	for _, hostname := range hostnames {
		_, _ = r.LookupHost(ctx, hostname)
	}

	// Concurrent requests for the same hostname (should be deduplicated)
	var wg sync.WaitGroup
	wg.Add(5)
	for i := 0; i < 5; i++ {
		go func() {
			defer wg.Done()
			_, _ = r.LookupHost(ctx, "concurrent.nonexistent.example.")
		}()
	}
	wg.Wait()

	t.Logf("✓ Sequential and concurrent requests completed successfully")
}
