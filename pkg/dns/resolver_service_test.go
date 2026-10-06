package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"

	"golang.org/x/net/dns/dnsmessage"
)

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

func (provider outcomeDNSProvider) Domains() []string          { return nil }
func (provider outcomeDNSProvider) DNSServers(string) []string { return nil }
func (provider outcomeDNSProvider) BeginDNSAttempt(string, string) (func(error), bool) {
	return func(err error) { provider.outcomes <- err }, true
}

func TestSERVFAILFeedbackAndRecoveryAreNotNegativeCached(t *testing.T) {
	backend := &recoveringResolver{}
	service, err := startResolverService("127.0.0.1:0", netutil.Limits{}, backend)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	prior := getTopologyDNSProvider()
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
	resolver := &resolver{cache: cache, hostCache: hostCache}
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

func (resolver *blockingResolver) LookupHost(ctx context.Context, hostname string) ([]string, error) {
	close(resolver.entered)
	defer close(resolver.exited)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestResolverServiceCloseDrainsUDPAndTCP(t *testing.T) {
	resolver := &blockingResolver{entered: make(chan struct{}), exited: make(chan struct{})}
	service, err := startResolverService("127.0.0.1:0", netutil.Limits{MaxConnections: 2, MaxWorkers: 3, ShutdownTimeout: time.Second}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	clients := make([]net.Conn, 0, 2)
	for index := 0; index < 2; index++ {
		client, err := net.Dial("tcp", service.tcpLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		clients = append(clients, client)
	}
	clients[1].Write([]byte{0})
	udp, err := net.Dial("udp", service.udpConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.Write(makeQuery(t, "example.com.", dnsmessage.TypeA))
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
		client.SetReadDeadline(time.Now().Add(time.Second))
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

func TestResolverServiceTCPDeadlineAndSuccess(t *testing.T) {
	service, err := startResolverService("127.0.0.1:0", netutil.Limits{IOTimeout: 50 * time.Millisecond}, &stubResolver{})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	client, err := net.Dial("tcp", service.tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(time.Second))
	query := makeQuery(t, "example.com.", dnsmessage.TypeA)
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	copy(frame[2:], query)
	client.Write(frame)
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
	client.Write([]byte{0})
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("partial header never expired")
	}
}

func TestResolverServiceUnreadResponseExpires(t *testing.T) {
	service := &ResolverService{resolver: &stubResolver{}, work: netutil.NewWork(netutil.Limits{IOTimeout: 20 * time.Millisecond})}
	left, right := net.Pipe()
	defer right.Close()
	done := make(chan struct{})
	go func() { defer close(done); defer left.Close(); service.handleTCPConnection(left) }()
	query := makeQuery(t, "example.com.", dnsmessage.TypeA)
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	copy(frame[2:], query)
	right.SetWriteDeadline(time.Now().Add(time.Second))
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
	defer right.Close()
	done := make(chan struct{})
	go func() { defer close(done); defer left.Close(); service.handleTCPConnection(left) }()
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

func (s *stubResolver) GetServerTierManager() ServerTierManager { return nil }

func makeQuery(t *testing.T, qName string, qType dnsmessage.Type) []byte {
	t.Helper()
	name, err := dnsmessage.NewName(qName)
	if err != nil {
		t.Fatalf("failed to create dns name: %v", err)
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1234, RecursionDesired: true})
	builder.EnableCompression()
	if err := builder.StartQuestions(); err != nil {
		t.Fatalf("failed to start question section: %v", err)
	}
	if err := builder.Question(dnsmessage.Question{Name: name, Type: qType, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatalf("failed to write question: %v", err)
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
	query := makeQuery(t, "example.com.", dnsmessage.TypeA)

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
	query := makeQuery(t, "host.", dnsmessage.TypeA)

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
