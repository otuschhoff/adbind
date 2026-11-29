package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	core "github.com/otuschhoff/adbind/ad/compat/dns"
	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestWireTruncatedTransportAndRestartIntegrity(t *testing.T) {
	name, _ := dnsmessage.NewName("dc.example.test.")
	question := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	for _, scenario := range []string{"truncated-udp", "wrong-id", "truncated-tcp"} {
		t.Run(scenario, func(t *testing.T) {
			tcp, udp := nettest.ListenPair(t)
			var workers sync.WaitGroup
			t.Cleanup(func() {
				closeDNSFixture(t, tcp)
				closeDNSFixture(t, udp)
				workers.Wait()
			})
			reply := func(request dnsmessage.Message, truncated bool) []byte {
				message := dnsmessage.Message{Header: dnsmessage.Header{ID: request.ID, Response: true, Authoritative: true, Truncated: truncated}, Questions: request.Questions, Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 4}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 9}}}}}
				if scenario == "wrong-id" {
					message.ID++
				}
				packet, err := message.Pack()
				if err != nil {
					t.Errorf("pack DNS fixture reply: %v", err)
					return nil
				}
				return packet
			}
			workers.Add(2)
			go func() {
				defer workers.Done()
				buffer := make([]byte, 512)
				length, address, err := udp.ReadFrom(buffer)
				if err != nil {
					return
				}
				var request dnsmessage.Message
				if request.Unpack(buffer[:length]) != nil {
					return
				}
				packet := reply(request, true)
				if n, writeErr := udp.WriteTo(packet[:len(packet)-2], address); writeErr != nil || n != len(packet)-2 {
					t.Errorf("write truncated UDP reply: wrote %d bytes: %v", n, writeErr)
				}
			}()
			go func() {
				defer workers.Done()
				connection, err := tcp.Accept()
				if err != nil {
					return
				}
				defer closeDNSFixture(t, connection)
				if deadlineErr := connection.SetDeadline(time.Now().Add(2 * time.Second)); deadlineErr != nil {
					t.Error(deadlineErr)
					return
				}
				var length [2]byte
				if _, err := io.ReadFull(connection, length[:]); err != nil {
					return
				}
				buffer := make([]byte, int(binary.BigEndian.Uint16(length[:])))
				if _, err := io.ReadFull(connection, buffer); err != nil {
					return
				}
				var request dnsmessage.Message
				if request.Unpack(buffer) != nil {
					return
				}
				packet := reply(request, scenario == "truncated-tcp")
				size := len(packet)
				if size == 0 || size > math.MaxUint16 {
					t.Errorf("unexpected DNS fixture reply size %d", size)
					return
				}
				binary.BigEndian.PutUint16(length[:], uint16(size))
				framed := append(length[:], packet...)
				if n, writeErr := connection.Write(framed); writeErr != nil || n != len(framed) {
					t.Errorf("write TCP reply: wrote %d of %d bytes: %v", n, len(framed), writeErr)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			message, err := exchangeWire(ctx, tcp.Addr().String(), question)
			if scenario == "truncated-udp" {
				if err != nil || message == nil || len(message.Answers) != 1 || !message.Authoritative || message.Answers[0].Header.TTL != 4 {
					t.Fatalf("TCP fallback failed: message=%v err=%v", message, err)
				}
			} else if err == nil {
				t.Fatal("invalid response accepted")
			}
		})
	}
	store, err := persist.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cache := newWireCache(store, CacheLimits{})
	now := time.Now().UTC()
	cache.now = func() time.Time { return now }
	message := &dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{question}, Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 9}}}}}
	key := core.Key(name.String(), dnsmessage.TypeA)
	cache.put(key, message, 30*time.Second)
	directory := store.Dir()
	if closeErr := store.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	store, err = persist.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDNSFixture(t, store)
	cache = newWireCache(store, CacheLimits{})
	cache.now = func() time.Time { return now.Add(3 * time.Second) }
	if reply, found := cache.get(key); !found || reply == nil || len(reply.Answers) == 0 || reply.Answers[0].Header.TTL != 27 {
		t.Fatal("restart lost TTL")
	}
	packet, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []wireEntry{
		{Version: 1, Packet: []byte{1, 2, 3}, StoredAt: now, ExpiresAt: now.Add(30 * time.Second)},
		{Version: 1, Packet: packet, StoredAt: now, ExpiresAt: now.Add(time.Hour)},
		{Version: 0, Packet: packet, StoredAt: now, ExpiresAt: now.Add(30 * time.Second)},
	} {
		if err := store.SetJSON(wirePrefix+key, invalid); err != nil {
			t.Fatal(err)
		}
		if _, found := cache.get(key); found {
			t.Fatal("corrupt/legacy packet accepted")
		}
	}
	zone, _ := dnsmessage.NewName("example.test.")
	message.RCode = dnsmessage.RCodeNameError
	message.Answers = nil
	message.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: zone, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 20}, Body: &dnsmessage.SOAResource{NS: zone, MBox: zone, MinTTL: 20}}}
	cache.put(key, message, 20*time.Second)
	if _, found := cache.get(key, 5*time.Second); found {
		t.Fatal("lower negative TTL policy ignored")
	}
	if _, found := cache.get(key, 0); found {
		t.Fatal("disabled negative cache policy ignored")
	}
	if _, found := cache.get(key, 30*time.Second); !found {
		t.Fatal("valid negative policy rejected")
	}
}

type stubResolver struct {
	lastLookupHost string
}

type blockingResolver struct {
	stubResolver
	entered chan struct{}
	exited  chan struct{}
}

type recoveringResolver struct {
	stubResolver
	healthy atomic.Bool
	calls   atomic.Int32
}

func (resolver *recoveringResolver) LookupHost(context.Context, string) ([]string, error) {
	resolver.calls.Add(1)
	if !resolver.healthy.Load() {
		return nil, &net.DNSError{Err: "SERVFAIL", IsTemporary: true}
	}
	return []string{"127.0.0.9"}, nil
}

type outcomeDNSProvider struct{ outcomes chan error }

type fallbackTestTiers struct {
	lookupPlans
	preferred, fallback []string
}

func (tiers fallbackTestTiers) LookupPlanWithReason(string) ([]string, []string, *LookupPlanReason) {
	return tiers.preferred, tiers.fallback, &LookupPlanReason{}
}

func TestZeroDelayFallbackStillResolves(t *testing.T) {
	service, err := startResolverTestService(t, netutil.Limits{}, &stubResolver{})
	if err != nil {
		t.Fatal(err)
	}
	defer closeDNSFixture(t, service)
	tiers := NewServerTierManager(0)
	tiers.lookupPlans = fallbackTestTiers{
		lookupPlans: tiers.lookupPlans,
		preferred:   []string{"127.0.0.1:1"},
		fallback:    []string{service.udpConn.LocalAddr().String()},
	}
	resolver := NewResolver(NewMemoryCache(time.Minute), NewMemoryHostCache(time.Minute), tiers, &Config{NegativeTTL: time.Minute})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addresses, err := resolver.LookupHost(ctx, "example.com.")
	if err != nil || len(addresses) == 0 {
		t.Fatalf("zero-delay fallback failed: addresses=%v err=%v", addresses, err)
	}
}

func (provider outcomeDNSProvider) Domains() []string          { return nil }
func (provider outcomeDNSProvider) DNSServers(string) []string { return nil }
func (provider outcomeDNSProvider) BeginDNSAttempt(string, string) (func(error), bool) {
	return func(err error) { provider.outcomes <- err }, true
}

func TestSERVFAILFeedbackAndRecoveryAreNotNegativeCached(t *testing.T) {
	backend := &recoveringResolver{}
	service, err := startResolverTestService(t, netutil.Limits{}, backend)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDNSFixture(t, service)
	prior := snapshotTopology().provider
	outcomes := make(chan error, 4)
	SetTopologyDNSProvider(outcomeDNSProvider{outcomes})
	defer SetTopologyDNSProvider(prior)
	tiers := NewServerTierManager(0)
	tiers.SetOSServers([]string{service.udpConn.LocalAddr().String()})
	hostCache := NewMemoryHostCache(time.Minute)
	resolver := NewResolver(NewMemoryCache(time.Minute), hostCache, tiers, &Config{NegativeTTL: time.Minute})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = resolver.LookupHost(ctx, "dc.example.test.")
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsTemporary {
		t.Fatalf("SERVFAIL cause lost: %v", err)
	}
	if feedback := <-outcomes; !errors.As(feedback, &dnsErr) || !dnsErr.IsTemporary {
		t.Fatalf("failure feedback lost: %v", feedback)
	}
	if feedback := <-outcomes; !errors.As(feedback, &dnsErr) || !dnsErr.IsTemporary {
		t.Fatalf("AAAA failure feedback lost: %v", feedback)
	}
	if addresses, negative, _ := hostCache.Get("dc.example.test."); negative || addresses != nil {
		t.Fatal("transient failure cached as absence")
	}
	calls := backend.calls.Load()
	backend.healthy.Store(true)
	addresses, err := resolver.LookupHost(ctx, "dc.example.test.")
	if err != nil || len(addresses) == 0 || backend.calls.Load() <= calls {
		t.Fatalf("recovery failed: %v %v", addresses, err)
	}
	if feedback := <-outcomes; feedback != nil {
		t.Fatalf("success feedback: %v", feedback)
	}
	if feedback := <-outcomes; feedback != nil {
		t.Fatalf("AAAA success feedback: %v", feedback)
	}
	absence := &net.DNSError{Err: "no such host", IsNotFound: true}
	if negativeCacheable(errors.Join(absence, &net.DNSError{Err: "SERVFAIL", IsTemporary: true})) {
		t.Fatal("mixed failure cached as absence")
	}
}

func TestDiscoveryInvalidationDoesNotClearUnrelatedRecords(t *testing.T) {
	cache := NewMemoryCache(time.Minute)
	hostCache := NewMemoryHostCache(time.Minute)
	cache.Set("_ldap._tcp.example.test.", []*net.SRV{{Target: "dc.example.test."}}, time.Hour)
	hostCache.Set("dc.example.test.", []string{"127.0.0.1"}, time.Hour)
	hostCache.Set("unrelated.example.test.", []string{"127.0.0.2"}, time.Hour)
	resolver := &CachingResolver{cache: cache, hostCache: hostCache}
	resolver.invalidateDiscoveryRecords([]string{"_ldap._tcp.example.test"}, []string{"dc.example.test"})
	if records, negative, _ := cache.Get("_ldap._tcp.example.test."); records != nil || negative {
		t.Fatal("SRV cache survived fresh discovery")
	}
	if addresses, negative, _ := hostCache.Get("dc.example.test."); addresses != nil || negative {
		t.Fatal("DC address cache survived fresh discovery")
	}
	if addresses, _, _ := hostCache.Get("unrelated.example.test."); len(addresses) == 0 {
		t.Fatal("unrelated host evicted")
	}
}

func TestWireCacheTTLAuthorityAndBounds(t *testing.T) {
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	cache := newWireCache(nil, CacheLimits{})
	cache.now = func() time.Time { return now }
	name, _ := dnsmessage.NewName("dc.example.test.")
	message := &dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true, Authoritative: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers:   []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 10}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 9}}}},
	}
	key := core.Key(name.String(), dnsmessage.TypeA)
	cache.put(key, message, core.TTL(message, time.Minute))
	now = now.Add(4 * time.Second)
	got, found := cache.get(key)
	if !found || got == nil || len(got.Answers) == 0 || got.Answers[0].Header.TTL != 6 || !got.Authoritative {
		t.Fatalf("TTL/authority lost: %+v", got)
	}
	got.Answers[0].Header.TTL = 100
	got, found = cache.get(key)
	if !found || got == nil || len(got.Answers) == 0 || got.Answers[0].Header.TTL != 6 {
		t.Fatal("caller mutated cache")
	}
	now = now.Add(6 * time.Second)
	if _, found := cache.get(key); found {
		t.Fatal("expired answer trusted")
	}
	message.Answers[0].Header.TTL = 0
	cache.put(key, message, core.TTL(message, time.Minute))
	if _, found := cache.get(key); found {
		t.Fatal("zero TTL cached")
	}
	message.Answers = nil
	message.RCode = dnsmessage.RCodeNameError
	if core.TTL(message, time.Minute) != 0 {
		t.Fatal("absence without SOA cached")
	}
	zone, _ := dnsmessage.NewName("example.test.")
	message.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: zone, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.SOAResource{NS: zone, MBox: zone, MinTTL: 5}}}
	if core.TTL(message, time.Minute) != 5*time.Second {
		t.Fatal("SOA minimum ignored")
	}
	message.RCode = dnsmessage.RCodeSuccess
	if core.TTL(message, time.Minute) != 5*time.Second {
		t.Fatal("NODATA TTL lost")
	}
	message.RCode = dnsmessage.RCodeServerFailure
	if core.TTL(message, time.Minute) != 0 {
		t.Fatal("SERVFAIL cached")
	}
	message.RCode = dnsmessage.RCodeSuccess
	if err := cache.core.SetLimits(2, cache.maxBytes); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"one", "two", "three"} {
		cache.put(key, message, time.Minute)
		now = now.Add(time.Second)
	}
	if entries, bytes := cache.core.Snapshot(); entries != 2 || bytes > cache.maxBytes {
		t.Fatal("cache capacity exceeded")
	}
}

func (resolver *blockingResolver) LookupHost(ctx context.Context, _ string) ([]string, error) {
	close(resolver.entered)
	defer close(resolver.exited)
	<-ctx.Done()
	return nil, ctx.Err()
}

func closeDNSFixture(t *testing.T, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Error(err)
	}
}

func writeDNSFixture(t *testing.T, writer io.Writer, data []byte) {
	t.Helper()
	n, err := writer.Write(data)
	if err != nil || n != len(data) {
		t.Fatalf("write DNS fixture: wrote %d of %d bytes: %v", n, len(data), err)
	}
}

func TestResolverServiceCloseDrainsUDPAndTCP(t *testing.T) {
	resolver := &blockingResolver{entered: make(chan struct{}), exited: make(chan struct{})}
	service, err := startResolverTestService(t, netutil.Limits{MaxConnections: 2, MaxWorkers: 3, ShutdownTimeout: time.Second}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDNSFixture(t, service) })
	clients := make([]net.Conn, 0, 2)
	for index := 0; index < 2; index++ {
		client, dialErr := net.Dial("tcp", service.tcpLn.Addr().String())
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		t.Cleanup(func() { closeDNSFixture(t, client) })
		clients = append(clients, client)
	}
	writeDNSFixture(t, clients[1], []byte{0})
	udp, err := net.Dial("udp", service.udpConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDNSFixture(t, udp) })
	writeDNSFixture(t, udp, makeAQuery(t, "example.com."))
	select {
	case <-resolver.entered:
	case <-time.After(time.Second):
		t.Fatal("UDP worker not started")
	}
	closed := make(chan error, 1)
	go func() { closed <- service.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown hung")
	}
	select {
	case <-resolver.exited:
	default:
		t.Fatal("UDP worker leaked")
	}
	for _, client := range clients {
		if deadlineErr := client.SetReadDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
			t.Fatal(deadlineErr)
		}
		if _, err := client.Read(make([]byte, 1)); err == nil {
			t.Fatal("accepted client leaked")
		}
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	connections, workers, size := service.work.Snapshot()
	if connections != 0 || workers != 0 || size != 0 {
		t.Fatal("service resources not drained")
	}
}

func startResolverTestService(t *testing.T, limits netutil.Limits, resolver resolverLookups) (*ResolverService, error) {
	t.Helper()
	tcp, udp := nettest.ListenPair(t)
	if tcp == nil || udp == nil {
		t.Fatal("paired DNS reservation returned a nil socket")
	}
	address := tcp.Addr().String()
	if err := errors.Join(tcp.Close(), udp.Close()); err != nil {
		t.Fatal("release paired DNS fixture reservation", err)
	}
	return startResolverService(address, limits, resolver)
}

func TestResolverServiceActualPortSharedByBothTransports(t *testing.T) {
	service, err := startResolverTestService(t, netutil.Limits{}, &stubResolver{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDNSFixture(t, service) })
	_, tcpPort, err := net.SplitHostPort(service.tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, udpPort, err := net.SplitHostPort(service.udpConn.LocalAddr().String())
	if err != nil || tcpPort == "0" || tcpPort != udpPort {
		t.Fatal("DNS transports do not share the actual nonzero port", tcpPort, udpPort, err)
	}
}

func TestResolverServiceUDPBindFailureReleasesTCP(t *testing.T) {
	tcp, _ := nettest.ListenPair(t)
	if tcp == nil {
		t.Fatal("paired DNS reservation returned a nil TCP socket")
	}
	address := tcp.Addr().String()
	if err := tcp.Close(); err != nil {
		t.Fatal(err)
	}
	service, err := startResolverService(address, netutil.Limits{}, &stubResolver{})
	if service != nil || err == nil {
		if service != nil {
			closeDNSFixture(t, service)
		}
		t.Fatal("occupied UDP port accepted", err)
	}
	var bind *net.OpError
	if !errors.As(err, &bind) || bind.Op != "listen" || bind.Net != "udp" {
		t.Fatal("failed UDP bind lost its cause", err)
	}
	reopened, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal("partial DNS startup leaked the TCP socket", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestResolverServiceTCPDeadlineAndSuccess(t *testing.T) {
	service, err := startResolverTestService(t, netutil.Limits{IOTimeout: 50 * time.Millisecond}, &stubResolver{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDNSFixture(t, service) })
	client, err := net.Dial("tcp", service.tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDNSFixture(t, client) })
	if deadlineErr := client.SetDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	frame := frameDNSFixture(t, makeAQuery(t, "example.com."))
	writeDNSFixture(t, client, frame)
	if _, err := io.ReadFull(client, frame[:2]); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, binary.BigEndian.Uint16(frame[:2]))
	if _, err := io.ReadFull(client, response); err != nil {
		t.Fatal(err)
	}
	var message dnsmessage.Message
	if err := message.Unpack(response); err != nil || len(message.Answers) != 1 {
		t.Fatalf("TCP response: %v", err)
	}
	writeDNSFixture(t, client, []byte{0})
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("partial header never expired")
	}
}

func TestResolverServiceUnreadResponseExpires(t *testing.T) {
	service := &ResolverService{resolver: &stubResolver{}, work: netutil.NewWork(netutil.Limits{IOTimeout: 20 * time.Millisecond})}
	left, right := net.Pipe()
	defer closeDNSFixture(t, right)
	done := make(chan struct{})
	go func() { defer close(done); defer closeDNSFixture(t, left); service.handleTCPConnection(left) }()
	frame := frameDNSFixture(t, makeAQuery(t, "example.com."))
	if err := right.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := right.Write(frame); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("unread response hung")
	}
	_, workers, size := service.work.Snapshot()
	if workers != 0 || size != 0 {
		t.Fatal("response credit leaked")
	}
}

func TestResolverServiceRejectsOverloadBeforeFrame(t *testing.T) {
	service := &ResolverService{work: netutil.NewWork(netutil.Limits{MaxBytes: 1})}
	left, right := net.Pipe()
	defer closeDNSFixture(t, right)
	done := make(chan struct{})
	go func() { defer close(done); defer closeDNSFixture(t, left); service.handleTCPConnection(left) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("overload waited for an unbounded frame")
	}
}

func (s *stubResolver) LookupSRV(ctx context.Context, service string) (string, []*net.SRV, error) {
	_ = ctx
	if service == "_ldap._tcp.example.com" {
		return service, []*net.SRV{{Target: "dc1.example.com.", Port: 389, Priority: 0, Weight: 100}}, nil
	}
	return "", nil, &net.DNSError{Err: "no such host", Name: service, IsNotFound: true}
}

func (s *stubResolver) LookupHost(ctx context.Context, hostname string) ([]string, error) {
	_ = ctx
	s.lastLookupHost = hostname
	if hostname == "example.com" {
		return []string{"192.0.2.10", "2001:db8::10"}, nil
	}
	if hostname == "host.example.com" {
		return []string{"192.0.2.20"}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: hostname, IsNotFound: true}
}

func (s *stubResolver) LookupAddr(ctx context.Context, ipAddr string) ([]string, error) {
	_ = ctx
	if ipAddr == "192.0.2.10" {
		return []string{"host.example.com."}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: ipAddr, IsNotFound: true}
}

func frameDNSFixture(t *testing.T, message []byte) []byte {
	t.Helper()
	size := len(message)
	if size == 0 || size > math.MaxUint16 {
		t.Fatalf("unexpected DNS fixture frame size %d", size)
	}
	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(size&math.MaxUint16))
	return append(prefix[:], message...)
}

func makeAQuery(t *testing.T, qName string) []byte {
	t.Helper()
	name, err := dnsmessage.NewName(qName)
	if err != nil {
		t.Fatalf("failed to create dns name: %v", err)
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1234, RecursionDesired: true})
	builder.EnableCompression()
	if startQuestionsErr := builder.StartQuestions(); startQuestionsErr != nil {
		t.Fatalf("failed to start question section: %v", startQuestionsErr)
	}
	if questionErr := builder.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); questionErr != nil {
		t.Fatalf("failed to write question: %v", questionErr)
	}
	msg, err := builder.Finish()
	if err != nil {
		t.Fatalf("failed to build query: %v", err)
	}
	return msg
}

func TestReverseLookupNameToIP(t *testing.T) {
	ip, err := reverseLookupNameToIP("10.2.0.192.in-addr.arpa.")
	if err != nil {
		t.Fatalf("expected valid reverse lookup name, got error: %v", err)
	}
	if ip != "192.0.2.10" {
		t.Fatalf("expected ip 192.0.2.10, got %s", ip)
	}
}

func TestHandleDNSQuery_A(t *testing.T) {
	svc := &ResolverService{resolver: &stubResolver{}}
	query := makeAQuery(t, "example.com.")

	respBytes, err := svc.handleDNSQuery(query)
	if err != nil {
		t.Fatalf("handleDNSQuery failed: %v", err)
	}

	var parser dnsmessage.Parser
	hdr, err := parser.Start(respBytes)
	if err != nil {
		t.Fatalf("failed to parse response header: %v", err)
	}
	if !hdr.Response {
		t.Fatalf("expected response flag set")
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("expected success response code, got %v", hdr.RCode)
	}

	if _, err := parser.Question(); err != nil {
		t.Fatalf("failed to parse question: %v", err)
	}

	var msg dnsmessage.Message
	if err := msg.Unpack(respBytes); err != nil {
		t.Fatalf("failed to unpack response message: %v", err)
	}
	if len(msg.Answers) == 0 {
		t.Fatalf("expected at least one answer")
	}
	ansHeader := msg.Answers[0].Header
	if ansHeader.Type != dnsmessage.TypeA {
		t.Fatalf("expected A answer, got %v", ansHeader.Type)
	}

	ansBody, ok := msg.Answers[0].Body.(*dnsmessage.AResource)
	if !ok {
		t.Fatalf("expected A resource body, got %T", msg.Answers[0].Body)
	}
	if net.IP(ansBody.A[:]).String() != "192.0.2.10" {
		t.Fatalf("expected A answer 192.0.2.10, got %s", net.IP(ansBody.A[:]).String())
	}
}

func TestHandleDNSQuery_A_ShortNameUsesPrimaryDomain(t *testing.T) {
	oldPrimary := GetPrimaryDNSDomain()
	oldDefault := GetDefaultLookupDomain()
	defer func() {
		SetPrimaryDNSDomain(oldPrimary)
		SetDefaultLookupDomain(oldDefault)
	}()

	SetPrimaryDNSDomain("example.com")
	SetDefaultLookupDomain("")

	stub := &stubResolver{}
	svc := &ResolverService{resolver: stub}
	query := makeAQuery(t, "host.")

	respBytes, err := svc.handleDNSQuery(query)
	if err != nil {
		t.Fatalf("handleDNSQuery failed: %v", err)
	}

	if stub.lastLookupHost != "host.example.com" {
		t.Fatalf("expected shortname to expand to host.example.com, got %s", stub.lastLookupHost)
	}

	var msg dnsmessage.Message
	if err := msg.Unpack(respBytes); err != nil {
		t.Fatalf("failed to unpack response message: %v", err)
	}
	if len(msg.Answers) == 0 {
		t.Fatalf("expected at least one answer")
	}
	if msg.Answers[0].Header.Type != dnsmessage.TypeA {
		t.Fatalf("expected A answer, got %v", msg.Answers[0].Header.Type)
	}
}
