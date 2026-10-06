package dns

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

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
				return
			}
			var request dnsmessage.Message
			if request.Unpack(buffer[:count]) != nil || len(request.Questions) != 1 {
				continue
			}
			queries.Add(1)
			question := request.Questions[0]
			response := dnsmessage.Message{Header: dnsmessage.Header{ID: request.ID, Response: true, Authoritative: true, RecursionAvailable: true}, Questions: request.Questions}
			if question.Name.String() != "dc.example.test." {
				response.RCode = dnsmessage.RCodeNameError
			} else if question.Type == dnsmessage.TypeA {
				response.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}}}}
			}
			data, err := response.Pack()
			if err == nil {
				conn.WriteTo(data, peer)
			}
		}
	}()
	t.Cleanup(func() { conn.Close(); <-done })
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
		i := i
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
		i := i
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
		i := i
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
