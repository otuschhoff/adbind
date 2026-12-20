package dns_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

const fixtureTimeout = 5 * time.Second

var (
	serverOne   = netip.MustParseAddrPort("192.0.2.1:53")
	serverTwo   = netip.MustParseAddrPort("192.0.2.2:53")
	serverThree = netip.MustParseAddrPort("192.0.2.3:53")
)

type wireRequest struct {
	Network string
	Server  netip.AddrPort
	Message dnsmessage.Message
}

type wireHandler func(context.Context, wireRequest) ([]byte, error)

// Each borrowed connection represents one private UDP datagram exchange or
// length-prefixed TCP exchange. No fixture consults host resolver configuration.
type wireFixture struct {
	t          *testing.T
	handler    wireHandler
	ctx        context.Context
	cancel     context.CancelFunc
	requests   chan wireRequest
	calls      atomic.Int32
	active     atomic.Int32
	peak       atomic.Int32
	mu         sync.Mutex
	conns      map[net.Conn]struct{}
	workers    sync.WaitGroup
	shortTCP   bool
	afterReply func(wireRequest)
}

type countedConn struct {
	net.Conn
	once    sync.Once
	fixture *wireFixture
}

func (c *countedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.fixture.active.Add(-1) })
	return err
}

func newWireFixture(t *testing.T, handler wireHandler) *wireFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	f := &wireFixture{
		t: t, handler: handler, ctx: ctx, cancel: cancel,
		requests: make(chan wireRequest, 4096), conns: make(map[net.Conn]struct{}),
	}
	t.Cleanup(func() {
		cancel()
		f.mu.Lock()
		for conn := range f.conns {
			_ = conn.Close()
		}
		f.mu.Unlock()
		done := make(chan struct{})
		go func() { f.workers.Wait(); close(done) }()
		waitSignal(t, done, "fixture workers to drain")
	})
	return f
}

func (f *wireFixture) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	if network != "udp" && network != "tcp" {
		return nil, fmt.Errorf("unexpected network %q", network)
	}
	f.calls.Add(1)
	active := f.active.Add(1)
	for old := f.peak.Load(); active > old; old = f.peak.Load() {
		if f.peak.CompareAndSwap(old, active) {
			break
		}
	}
	raw, peer := net.Pipe()
	client := &countedConn{Conn: raw, fixture: f}
	f.mu.Lock()
	f.conns[client] = struct{}{}
	f.conns[peer] = struct{}{}
	f.mu.Unlock()
	f.workers.Go(func() {
		defer func() {
			_ = peer.Close()
			f.mu.Lock()
			delete(f.conns, client)
			delete(f.conns, peer)
			f.mu.Unlock()
		}()
		packet, readErr := readFixturePacket(peer, network)
		if readErr != nil {
			return
		}
		var query dnsmessage.Message
		if err := query.Unpack(packet); err != nil {
			f.t.Errorf("fixture received malformed query: %v", err)
			return
		}
		if len(query.Questions) != 1 || query.Questions[0].Class != dnsmessage.ClassINET || !query.RecursionDesired {
			f.t.Errorf("expected one recursive IN question: %+v", query)
			return
		}
		request := wireRequest{Network: network, Server: endpoint, Message: query}
		select {
		case f.requests <- request:
		case <-f.ctx.Done():
			return
		}
		workCtx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(f.ctx, cancel)
		defer stop()
		defer cancel()
		response, err := f.handler(workCtx, request)
		if err != nil {
			return
		}
		if network == "tcp" {
			length := len(response)
			if f.shortTCP {
				length += 7
			}
			size, ok := fixtureTCPSize(f.t, length)
			if !ok {
				return
			}
			if _, err := peer.Write(size[:]); err != nil {
				return
			}
		}
		if _, err := peer.Write(response); err == nil && f.afterReply != nil {
			f.afterReply(request)
		}
	})
	return client, nil
}

func readFixturePacket(conn net.Conn, network string) ([]byte, error) {
	if network == "tcp" {
		return readFixtureTCPPacket(conn)
	}
	packet := make([]byte, 65535)
	n, err := conn.Read(packet)
	return packet[:n], err
}

func readFixtureTCPPacket(conn net.Conn) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	packet := make([]byte, int(binary.BigEndian.Uint16(size[:])))
	if _, err := io.ReadFull(conn, packet); err != nil {
		return nil, err
	}
	return packet, nil
}

func fixtureTCPSize(t *testing.T, length int) ([2]byte, bool) {
	t.Helper()
	var size [2]byte
	if length < 0 || length > math.MaxUint16 {
		t.Errorf("fixture TCP frame length out of range: %d", length)
		return size, false
	}
	binary.BigEndian.PutUint16(size[:], uint16(length))
	return size, true
}

func waitSignal(t *testing.T, signal <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(fixtureTimeout):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func nextRequest(t *testing.T, f *wireFixture) wireRequest {
	t.Helper()
	select {
	case request := <-f.requests:
		return request
	case <-time.After(fixtureTimeout):
		t.Fatal("timed out waiting for DNS question")
		return wireRequest{}
	}
}

type queryOutcome struct {
	result dns.Result
	err    error
}

func startAQuery(ctx context.Context, c *dns.Client, name string) <-chan queryOutcome {
	done := make(chan queryOutcome, 1)
	go func() {
		result, err := c.Query(ctx, name, dnsmessage.TypeA)
		done <- queryOutcome{result, err}
	}()
	return done
}

func finishQuery(t *testing.T, done <-chan queryOutcome) queryOutcome {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(fixtureTimeout):
		t.Fatal("DNS operation did not finish")
		return queryOutcome{}
	}
}

func fixtureClient(t *testing.T, f *wireFixture, change func(*dns.Options)) *dns.Client {
	t.Helper()
	options := dns.Options{
		Servers: []netip.AddrPort{serverOne}, Timeout: fixtureTimeout,
		AttemptTimeout: 2 * time.Second, DialContext: f.dial,
	}
	if change != nil {
		change(&options)
	}
	client, err := dns.New(options)
	if err != nil {
		t.Fatal("New:", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
		defer cancel()
		if err := client.Close(ctx); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return client
}

func name(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

func reply(request wireRequest) dnsmessage.Message {
	return dnsmessage.Message{
		Header: dnsmessage.Header{
			ID: request.Message.ID, Response: true, RecursionDesired: true,
			RecursionAvailable: true, AuthenticData: true,
		},
		Questions: append([]dnsmessage.Question(nil), request.Message.Questions...),
	}
}

func resource(owner string, kind dnsmessage.Type, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name(owner), Type: kind, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   body,
	}
}

func pack(t *testing.T, message dnsmessage.Message) []byte {
	t.Helper()
	packet, err := message.Pack()
	if err != nil {
		t.Errorf("fixture Pack: %v", err)
	}
	return packet
}

func positive(t *testing.T, request wireRequest) []byte {
	message := reply(request)
	question := request.Message.Questions[0]
	var body dnsmessage.ResourceBody
	switch question.Type {
	case dnsmessage.TypeA:
		body = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 80}}
	case dnsmessage.TypeAAAA:
		body = &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::80").As16()}
	case dnsmessage.TypeCNAME:
		body = &dnsmessage.CNAMEResource{CNAME: name("canonical.test.")}
	case dnsmessage.TypeSRV:
		body = &dnsmessage.SRVResource{Target: name("service.test."), Port: 1389, Priority: 7, Weight: 11}
	case dnsmessage.TypeMX:
		body = &dnsmessage.MXResource{Pref: 23, MX: name("mail.test.")}
	case dnsmessage.TypeTXT:
		body = &dnsmessage.TXTResource{TXT: []string{"first", "second"}}
	case dnsmessage.TypeNS:
		body = &dnsmessage.NSResource{NS: name("ns.test.")}
	case dnsmessage.TypeSOA:
		body = &dnsmessage.SOAResource{NS: name("ns.test."), MBox: name("admin.test."), Serial: 19, MinTTL: 60}
	case dnsmessage.TypePTR:
		body = &dnsmessage.PTRResource{PTR: name("pointer.test.")}
	case dnsmessage.TypeOPT, dnsmessage.TypeSVCB, dnsmessage.TypeHTTPS, dnsmessage.TypeWKS,
		dnsmessage.TypeHINFO, dnsmessage.TypeMINFO, dnsmessage.TypeAXFR, dnsmessage.TypeALL:
		fallthrough
	default:
		t.Errorf("unexpected fixture type %v", question.Type)
		return nil
	}
	message.Answers = []dnsmessage.Resource{resource(question.Name.String(), question.Type, body)}
	return pack(t, message)
}

func negative(t *testing.T, request wireRequest, code dnsmessage.RCode, proof bool) []byte {
	message := reply(request)
	message.RCode = code
	if proof {
		message.Authorities = []dnsmessage.Resource{resource("test.", dnsmessage.TypeSOA,
			&dnsmessage.SOAResource{NS: name("ns.test."), MBox: name("admin.test."), Serial: 1, MinTTL: 60})}
	}
	return pack(t, message)
}

func requireError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("expected errors.Is(%v), got %v", want, err)
	}
}

func requirePositive(t *testing.T, outcome queryOutcome) {
	t.Helper()
	if outcome.err != nil || outcome.result.Message == nil || len(outcome.result.Message.Answers) == 0 {
		t.Fatalf("expected complete positive response, got %+v, %v", outcome.result, outcome.err)
	}
	if outcome.result.Message.AuthenticData {
		t.Fatal("routing result retained implied DNSSEC authentication")
	}
	if outcome.result.Generation == 0 || len(outcome.result.Answers) != 1 {
		t.Fatalf("missing pinned generation/answer provenance: %+v", outcome.result.Metadata)
	}
	answer := outcome.result.Answers[0]
	if answer.Generation != outcome.result.Generation || !answer.Server.IsValid() {
		t.Fatalf("invalid answer provenance: %+v", outcome.result.Metadata)
	}
}

func requireDrained(t *testing.T, c *dns.Client) {
	t.Helper()
	snapshot := c.Snapshot()
	if snapshot.ActiveOperations != 0 || snapshot.ActiveAttempts != 0 {
		t.Fatalf("returned before owned work drained: %+v", snapshot)
	}
}

func requireHealthy(t *testing.T, c *dns.Client) {
	t.Helper()
	for _, endpoint := range c.Snapshot().Servers {
		if endpoint.Failures != 0 || !endpoint.NextAttempt.IsZero() {
			t.Fatalf("nonfailure penalized endpoint: %+v", endpoint)
		}
	}
}

func TestConstructorValidationCopyAndNoIO(t *testing.T) {
	var calls atomic.Int32
	servers := []netip.AddrPort{serverOne}
	options := dns.Options{
		Servers: servers,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			calls.Add(1)
			return nil, errors.New("constructor must not dial")
		},
		Observe: func(dns.Event) { calls.Add(1) },
	}
	client, err := dns.New(options)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close(t.Context()) }()
	servers[0] = serverTwo
	snapshot := client.Snapshot()
	if calls.Load() != 0 || snapshot.ActiveOperations != 0 || snapshot.ActiveAttempts != 0 ||
		len(snapshot.Servers) != 1 || snapshot.Servers[0].Server != serverOne {
		t.Fatalf("constructor performed work or retained input: calls=%d snapshot=%+v", calls.Load(), snapshot)
	}
	snapshot.Servers[0].Server = serverThree
	if client.Snapshot().Servers[0].Server != serverOne {
		t.Fatal("Snapshot aliases owner state")
	}
	tests := []struct {
		name   string
		change func(*dns.Options)
	}{
		{"missing servers", func(o *dns.Options) { o.Servers = nil }},
		{"zero endpoint", func(o *dns.Options) { o.Servers = []netip.AddrPort{{}} }},
		{"zero port", func(o *dns.Options) { o.Servers = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:0")} }},
		{"unspecified address", func(o *dns.Options) { o.Servers = []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:53")} }},
		{"multicast address", func(o *dns.Options) { o.Servers = []netip.AddrPort{netip.MustParseAddrPort("224.0.0.1:53")} }},
		{"negative timeout", func(o *dns.Options) { o.Timeout = -time.Second }},
		{"excess timeout", func(o *dns.Options) { o.Timeout = 31 * time.Second }},
		{"negative attempt timeout", func(o *dns.Options) { o.AttemptTimeout = -time.Second }},
		{"excess attempt timeout", func(o *dns.Options) { o.AttemptTimeout = 11 * time.Second }},
		{"negative operations", func(o *dns.Options) { o.MaxOperations = -1 }},
		{"excess operations", func(o *dns.Options) { o.MaxOperations = 1025 }},
		{"negative attempts", func(o *dns.Options) { o.MaxAttempts = -1 }},
		{"excess attempts", func(o *dns.Options) { o.MaxAttempts = 129 }},
		{"negative concurrency", func(o *dns.Options) { o.ConcurrentServers = -1 }},
		{"excess concurrency", func(o *dns.Options) { o.ConcurrentServers = 33 }},
		{"negative servers", func(o *dns.Options) { o.MaxServers = -1 }},
		{"excess servers", func(o *dns.Options) { o.MaxServers = 129 }},
		{"negative aliases", func(o *dns.Options) { o.MaxAliases = -1 }},
		{"excess aliases", func(o *dns.Options) { o.MaxAliases = 17 }},
		{"negative records", func(o *dns.Options) { o.MaxRecords = -1 }},
		{"excess records", func(o *dns.Options) { o.MaxRecords = 8193 }},
		{"negative addresses", func(o *dns.Options) { o.MaxAddresses = -1 }},
		{"excess addresses", func(o *dns.Options) { o.MaxAddresses = 4097 }},
		{"negative bytes", func(o *dns.Options) { o.MaxMessageBytes = -1 }},
		{"excess bytes", func(o *dns.Options) { o.MaxMessageBytes = 65536 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			invalid := options
			invalid.Servers = []netip.AddrPort{serverOne}
			test.change(&invalid)
			other, invalidErr := dns.New(invalid)
			if other != nil {
				_ = other.Close(t.Context())
				t.Error("invalid constructor returned a client")
			}
			requireError(t, invalidErr, dns.ErrInvalidOptions)
		})
	}
	overflow := options
	overflow.Servers = []netip.AddrPort{serverOne, serverTwo}
	overflow.MaxServers = 1
	other, err := dns.New(overflow)
	if other != nil {
		_ = other.Close(t.Context())
		t.Error("server overflow was silently truncated")
	}
	requireError(t, err, dns.ErrCapacity)
	if calls.Load() != 0 {
		t.Fatal("validation performed I/O or observation")
	}
}

func TestQuestionValidationAndSupportedTypes(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		return positive(t, request), nil
	})
	client := fixtureClient(t, f, nil)
	for _, test := range []struct {
		name string
		kind dnsmessage.Type
	}{
		{"", dnsmessage.TypeA},
		{"bad..test", dnsmessage.TypeA},
		{strings.Repeat("x", 64) + ".test", dnsmessage.TypeA},
		{strings.Repeat("a.", 128), dnsmessage.TypeA},
		{"caf\u00e9.test", dnsmessage.TypeA},
		{"bad name.test", dnsmessage.TypeA},
		{"bad\x00.test", dnsmessage.TypeA},
		{"good.test", dnsmessage.TypeALL},
		{"good.test", dnsmessage.Type(252)},
		{"good.test", dnsmessage.Type(251)},
		{"good.test", dnsmessage.Type(0)},
		{"good.test", dnsmessage.Type(65)},
	} {
		t.Run(fmt.Sprintf("%q/type=%d", test.name, test.kind), func(t *testing.T) {
			before := f.calls.Load()
			result, err := client.Query(t.Context(), test.name, test.kind)
			requireError(t, err, dns.ErrInvalidOptions)
			if result.Message != nil || f.calls.Load() != before {
				t.Fatal("invalid input returned a response or sent wire work")
			}
		})
	}
	for _, test := range []struct {
		kind dnsmessage.Type
		body dnsmessage.ResourceBody
	}{
		{dnsmessage.TypeA, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 80}}},
		{dnsmessage.TypeAAAA, &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::80").As16()}},
		{dnsmessage.TypeSRV, &dnsmessage.SRVResource{Target: name("service.test."), Port: 1389, Priority: 7, Weight: 11}},
		{dnsmessage.TypeMX, &dnsmessage.MXResource{Pref: 23, MX: name("mail.test.")}},
		{dnsmessage.TypeTXT, &dnsmessage.TXTResource{TXT: []string{"first", "second"}}},
		{dnsmessage.TypeNS, &dnsmessage.NSResource{NS: name("ns.test.")}},
		{dnsmessage.TypeSOA, &dnsmessage.SOAResource{NS: name("ns.test."), MBox: name("admin.test."), Serial: 19, MinTTL: 60}},
		{dnsmessage.TypePTR, &dnsmessage.PTRResource{PTR: name("pointer.test.")}},
		{dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name("canonical.test.")}},
	} {
		t.Run(fmt.Sprintf("supported/type=%d", test.kind), func(t *testing.T) {
			before := f.calls.Load()
			result, err := client.Query(t.Context(), "_service._tcp.test", test.kind)
			requirePositive(t, queryOutcome{result, err})
			request := nextRequest(t, f)
			if request.Message.Questions[0].Name.String() != "_service._tcp.test." ||
				request.Message.Questions[0].Type != test.kind {
				t.Fatalf("question expanded or type changed: %+v", request.Message.Questions)
			}
			if len(result.Message.Answers) != 1 {
				t.Fatalf("typed query changed RRset: %+v", result.Message.Answers)
			}
			record := result.Message.Answers[0]
			if record.Header.Type != test.kind || record.Header.Class != dnsmessage.ClassINET ||
				record.Header.Name.String() != "_service._tcp.test." || record.Header.TTL != 60 ||
				!reflect.DeepEqual(record.Body, test.body) {
				t.Fatalf("typed response changed advertised fields: got %+v body=%+v, want type=%d body=%+v",
					record.Header, record.Body, test.kind, test.body)
			}
			if result.Metadata.Answers[0].Kind != test.kind || f.calls.Load()-before != 1 {
				t.Fatalf("raw type lost provenance or followed target: metadata=%+v calls=%d",
					result.Metadata, f.calls.Load()-before)
			}
		})
	}
	result, err := client.Query(t.Context(), ".", dnsmessage.TypeNS)
	requirePositive(t, queryOutcome{result, err})
	if nextRequest(t, f).Message.Questions[0].Name.String() != "." {
		t.Fatal("DNS root question changed")
	}
}

func TestFreshSequentialAndConcurrentIdenticalQueries(t *testing.T) {
	var sequence atomic.Uint32
	var gate atomic.Pointer[chan struct{}]
	f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
		if barrier := gate.Load(); barrier != nil {
			select {
			case <-*barrier:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		last := sequence.Add(1)
		if last > math.MaxUint8 {
			return nil, fmt.Errorf("fixture address sequence out of range: %d", last)
		}
		message := reply(request)
		message.Answers = []dnsmessage.Resource{resource("fresh.test.", dnsmessage.TypeA,
			&dnsmessage.AResource{A: [4]byte{192, 0, 2, byte(last)}})}
		return pack(t, message), nil
	})
	client := fixtureClient(t, f, nil)
	first, err := client.Query(t.Context(), "fresh.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{first, err})
	second, err := client.Query(t.Context(), "fresh.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{second, err})
	if reflect.DeepEqual(first.Message.Answers, second.Message.Answers) || f.calls.Load() != 2 {
		t.Fatal("sequential identical queries reused application data")
	}
	nextRequest(t, f)
	nextRequest(t, f)
	release := make(chan struct{})
	gate.Store(&release)
	a := startAQuery(t.Context(), client, "fresh.test")
	b := startAQuery(t.Context(), client, "fresh.test")
	nextRequest(t, f)
	nextRequest(t, f)
	if snapshot := client.Snapshot(); snapshot.ActiveOperations != 2 {
		t.Fatalf("concurrent identical operations were coalesced: %+v", snapshot)
	}
	close(release)
	one, two := finishQuery(t, a), finishQuery(t, b)
	requirePositive(t, one)
	requirePositive(t, two)
	if f.calls.Load() != 4 || reflect.DeepEqual(one.result.Message.Answers, two.result.Message.Answers) {
		t.Fatal("concurrent identical queries shared wire work/results")
	}
	requireDrained(t, client)
}

func TestProvisionalNegativeCannotBeatSlowerPositive(t *testing.T) {
	for _, code := range []dnsmessage.RCode{dnsmessage.RCodeNameError, dnsmessage.RCodeSuccess} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			negativeSent := make(chan struct{})
			f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
				if request.Server == serverOne {
					return negative(t, request, code, true), nil
				}
				select {
				case <-negativeSent:
					return positive(t, request), nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			})
			f.afterReply = func(request wireRequest) {
				if request.Server == serverOne {
					close(negativeSent)
				}
			}
			client := fixtureClient(t, f, func(o *dns.Options) { o.Servers = []netip.AddrPort{serverOne, serverTwo} })
			result, err := client.Query(t.Context(), "race.test", dnsmessage.TypeA)
			requirePositive(t, queryOutcome{result, err})
			if result.Metadata.Answers[0].Server != serverTwo {
				t.Fatalf("negative won race: %+v", result.Metadata)
			}
			requireHealthy(t, client)
			requireDrained(t, client)
		})
	}
}

func TestNegativeAgreementAndMixedFailureMatrix(t *testing.T) {
	for _, test := range []struct {
		name     string
		first    dnsmessage.RCode
		second   dnsmessage.RCode
		proof    bool
		closeTwo bool
		want     error
		healthy  bool
	}{
		{"consistent NXDOMAIN", dnsmessage.RCodeNameError, dnsmessage.RCodeNameError, true, false, dns.ErrNotFound, true},
		{"consistent NODATA", dnsmessage.RCodeSuccess, dnsmessage.RCodeSuccess, true, false, dns.ErrNoData, true},
		{"conflicting negatives", dnsmessage.RCodeNameError, dnsmessage.RCodeSuccess, true, false, dns.ErrInconsistent, true},
		{"missing SOA", dnsmessage.RCodeNameError, dnsmessage.RCodeNameError, false, false, dns.ErrUnavailable, false},
		{"SERVFAIL", dnsmessage.RCodeNameError, dnsmessage.RCodeServerFailure, true, false, dns.ErrUnavailable, false},
		{"REFUSED", dnsmessage.RCodeSuccess, dnsmessage.RCodeRefused, true, false, dns.ErrUnavailable, false},
		{"transport failure", dnsmessage.RCodeNameError, dnsmessage.RCodeNameError, true, true, dns.ErrUnavailable, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				code := test.first
				if request.Server == serverTwo {
					if test.closeTwo {
						return nil, io.ErrUnexpectedEOF
					}
					code = test.second
				}
				return negative(t, request, code, test.proof), nil
			})
			client := fixtureClient(t, f, func(o *dns.Options) { o.Servers = []netip.AddrPort{serverOne, serverTwo} })
			result, err := client.Query(t.Context(), "absent.test", dnsmessage.TypeA)
			requireError(t, err, test.want)
			if result.Message != nil {
				t.Fatal("negative/failure returned successful payload")
			}
			if f.calls.Load() != 2 {
				t.Fatalf("absence did not examine complete pinned plan: calls=%d", f.calls.Load())
			}
			if test.healthy {
				requireHealthy(t, client)
			}
			requireDrained(t, client)
		})
	}
}

func TestNegativeProofMustBeRelevantAndBackoffIsNotAbsence(t *testing.T) {
	t.Run("unrelated SOA", func(t *testing.T) {
		f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
			message := reply(request)
			message.RCode = dnsmessage.RCodeNameError
			message.Authorities = []dnsmessage.Resource{resource("other.invalid.", dnsmessage.TypeSOA,
				&dnsmessage.SOAResource{NS: name("ns.other.invalid."), MBox: name("admin.other.invalid.")})}
			return pack(t, message), nil
		})
		client := fixtureClient(t, f, nil)
		_, err := client.Query(t.Context(), "absent.test", dnsmessage.TypeA)
		requireError(t, err, dns.ErrUnavailable)
	})
	t.Run("failed or unattempted server", func(t *testing.T) {
		var phase atomic.Bool
		f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
			if request.Server == serverTwo && !phase.Load() {
				return nil, io.ErrUnexpectedEOF
			}
			return negative(t, request, dnsmessage.RCodeNameError, true), nil
		})
		client := fixtureClient(t, f, func(o *dns.Options) { o.Servers = []netip.AddrPort{serverOne, serverTwo} })
		_, err := client.Query(t.Context(), "absent.test", dnsmessage.TypeA)
		requireError(t, err, dns.ErrUnavailable)
		phase.Store(true)
		before := f.calls.Load()
		_, err = client.Query(t.Context(), "absent.test", dnsmessage.TypeA)
		// A skipped unhealthy endpoint cannot prove absence. If policy retries it
		// immediately, only the complete second pair can establish NXDOMAIN.
		if !errors.Is(err, dns.ErrUnavailable) && errors.Is(err, dns.ErrNotFound) && f.calls.Load()-before != 2 {
			t.Fatalf("backoff endpoint counted as negative evidence: calls=%d err=%v", f.calls.Load()-before, err)
		}
		if err != nil && !errors.Is(err, dns.ErrUnavailable) && !errors.Is(err, dns.ErrNotFound) {
			t.Fatalf("unexpected retry result: %v", err)
		}
	})
}

func TestTypedCNAMEAndBoundedConvenienceAliases(t *testing.T) {
	t.Run("typed query preserves alias", func(t *testing.T) {
		f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
			message := reply(request)
			message.Answers = []dnsmessage.Resource{resource("alias.test.", dnsmessage.TypeCNAME,
				&dnsmessage.CNAMEResource{CNAME: name("external.example.")})}
			return pack(t, message), nil
		})
		client := fixtureClient(t, f, nil)
		result, err := client.Query(t.Context(), "alias.test", dnsmessage.TypeA)
		requirePositive(t, queryOutcome{result, err})
		if f.calls.Load() != 1 || result.Message.Answers[0].Header.Type != dnsmessage.TypeCNAME {
			t.Fatal("typed Query followed or discarded CNAME")
		}
	})
	t.Run("host follows external alias in same pool", func(t *testing.T) {
		f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
			if request.Message.Questions[0].Name.String() == "alias.test." {
				message := reply(request)
				message.Answers = []dnsmessage.Resource{resource("alias.test.", dnsmessage.TypeCNAME,
					&dnsmessage.CNAMEResource{CNAME: name("external.example.")})}
				return pack(t, message), nil
			}
			return positive(t, request), nil
		})
		client := fixtureClient(t, f, nil)
		result, err := client.LookupHost(t.Context(), "alias.test")
		if err != nil || result.Canonical != "external.example." || len(result.Addresses) != 2 {
			t.Fatalf("bounded alias lookup: %+v %v", result, err)
		}
		if len(result.Answers) < 2 {
			t.Fatal("family/alias provenance omitted")
		}
		for len(f.requests) > 0 {
			request := nextRequest(t, f)
			if request.Server != serverOne {
				t.Fatal("external alias escaped configured pool")
			}
		}
	})
	for _, mode := range []string{"cycle", "conflicting", "depth"} {
		t.Run(mode, func(t *testing.T) {
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				owner := request.Message.Questions[0].Name.String()
				target := "second.test."
				if owner == "second.test." {
					target = "alias.test."
					if mode == "depth" {
						target = "third.test."
					}
				}
				message := reply(request)
				message.Answers = []dnsmessage.Resource{resource(owner, dnsmessage.TypeCNAME,
					&dnsmessage.CNAMEResource{CNAME: name(target)})}
				if mode == "conflicting" {
					message.Answers = append(message.Answers, resource(owner, dnsmessage.TypeCNAME,
						&dnsmessage.CNAMEResource{CNAME: name("conflict.test.")}))
				}
				return pack(t, message), nil
			})
			client := fixtureClient(t, f, func(o *dns.Options) { o.MaxAliases = 1 })
			result, err := client.LookupHost(t.Context(), "alias.test")
			if err == nil || len(result.Addresses) != 0 {
				t.Fatalf("invalid alias chain yielded subset: %+v %v", result, err)
			}
			if f.calls.Load() > 4 {
				t.Fatalf("alias work exceeded bounded depth: %d", f.calls.Load())
			}
		})
	}
}

func TestCompleteHostFamilyOutcomeMatrix(t *testing.T) {
	for _, test := range []struct {
		name  string
		a     string
		aaaa  string
		want  error
		count int
	}{
		{"both positive", "positive", "positive", nil, 2},
		{"A and AAAA NODATA", "positive", "nodata", nil, 1},
		{"A NODATA and AAAA", "nodata", "positive", nil, 1},
		{"both NODATA", "nodata", "nodata", dns.ErrNoData, 0},
		{"both NXDOMAIN", "nxdomain", "nxdomain", dns.ErrNotFound, 0},
		{"positive and NXDOMAIN", "positive", "nxdomain", nil, 1},
		{"NXDOMAIN and positive", "nxdomain", "positive", nil, 1},
		{"positive and failure", "positive", "failure", nil, 1},
		{"both failures", "failure", "failure", dns.ErrUnavailable, 0},
		{"no usable addresses", "nodata", "failure", dns.ErrUnavailable, 0},
		{"failure and positive", "failure", "positive", nil, 1},
		{"different negatives", "nxdomain", "nodata", dns.ErrInconsistent, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				mode := test.a
				if request.Message.Questions[0].Type == dnsmessage.TypeAAAA {
					mode = test.aaaa
				}
				switch mode {
				case "positive":
					return positive(t, request), nil
				case "nodata":
					return negative(t, request, dnsmessage.RCodeSuccess, true), nil
				case "nxdomain":
					return negative(t, request, dnsmessage.RCodeNameError, true), nil
				default:
					return nil, io.ErrUnexpectedEOF
				}
			})
			client := fixtureClient(t, f, nil)
			result, err := client.LookupHost(t.Context(), "host.test")
			if test.want != nil {
				requireError(t, err, test.want)
			} else if err != nil {
				t.Fatal(err)
			}
			if len(result.Addresses) != test.count {
				t.Fatalf("family completeness: got %+v err=%v, want %d addresses", result, err, test.count)
			}
			if test.a == "nodata" && test.aaaa == "positive" && !result.Addresses[0].Is6() {
				t.Fatal("IPv6-only behavior changed", result)
			}
			if f.calls.Load() != 2 {
				t.Fatalf("host lookup did not obtain both family outcomes: %d", f.calls.Load())
			}
			requireDrained(t, client)
		})
	}
	t.Run("address capacity rejects entire result", func(t *testing.T) {
		f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
			return positive(t, request), nil
		})
		client := fixtureClient(t, f, func(o *dns.Options) { o.MaxAddresses = 1 })
		result, err := client.LookupHost(t.Context(), "host.test")
		requireError(t, err, dns.ErrCapacity)
		if len(result.Addresses) != 0 {
			t.Fatal("address overflow silently truncated result")
		}
	})
}

func TestSRVAdvertisedFieldsDisabledAndInconsistentTargets(t *testing.T) {
	for _, mode := range []string{"normal", "disabled", "mixed", "alias"} {
		t.Run(mode, func(t *testing.T) {
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				question := request.Message.Questions[0]
				if question.Type != dnsmessage.TypeSRV {
					t.Errorf("SRV lookup performed target-address lookup: %+v", question)
				}
				message := reply(request)
				if mode == "alias" && question.Name.String() == "_service._tcp.test." {
					message.Answers = []dnsmessage.Resource{resource(question.Name.String(), dnsmessage.TypeCNAME,
						&dnsmessage.CNAMEResource{CNAME: name("_service._tcp.external.example.")})}
					return pack(t, message), nil
				}
				target := "service.test."
				if mode == "disabled" || mode == "mixed" {
					target = "."
				}
				message.Answers = []dnsmessage.Resource{resource(question.Name.String(), dnsmessage.TypeSRV,
					&dnsmessage.SRVResource{Target: name(target), Port: 1389, Priority: 7, Weight: 11})}
				if mode == "mixed" {
					message.Answers = append(message.Answers, resource(question.Name.String(), dnsmessage.TypeSRV,
						&dnsmessage.SRVResource{Target: name("usable.test."), Port: 8443, Priority: 3, Weight: 17}))
				}
				return pack(t, message), nil
			})
			client := fixtureClient(t, f, nil)
			result, err := client.LookupSRV(t.Context(), "_service._tcp.test")
			switch mode {
			case "disabled":
				requireError(t, err, dns.ErrNoData)
				if len(result.Records) != 0 || !strings.Contains(strings.ToLower(err.Error()), "disabl") {
					t.Fatalf("disabled service missing reason or yielded record: %+v %v", result, err)
				}
			case "mixed":
				requireError(t, err, dns.ErrInconsistent)
				if len(result.Records) != 0 {
					t.Fatal("mixed disabled service yielded subset")
				}
			default:
				if err != nil || len(result.Records) != 1 {
					t.Fatalf("SRV: %+v %v", result, err)
				}
				record := result.Records[0]
				if record.Target != "service.test." || record.Port != 1389 || record.Priority != 7 || record.Weight != 11 {
					t.Fatalf("advertised fields altered: %+v", record)
				}
				if mode == "alias" && result.Canonical != "_service._tcp.external.example." {
					t.Fatalf("SRV alias canonical lost: %+v", result)
				}
			}
			wantCalls := int32(1)
			if mode == "alias" {
				wantCalls = 2
			}
			if f.calls.Load() != wantCalls {
				t.Fatalf("SRV invented target resolution or extra work: %d", f.calls.Load())
			}
		})
	}
}

func TestResultsMessagesBodiesAndSnapshotsAreCallerOwned(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		return positive(t, request), nil
	})
	client := fixtureClient(t, f, nil)
	first, err := client.Query(t.Context(), "copy.test", dnsmessage.TypeTXT)
	requirePositive(t, queryOutcome{first, err})
	second, err := client.Query(t.Context(), "copy.test", dnsmessage.TypeTXT)
	requirePositive(t, queryOutcome{second, err})
	first.Message.Questions[0].Name = name("changed.invalid.")
	firstTXT, ok := first.Message.Answers[0].Body.(*dnsmessage.TXTResource)
	if !ok {
		t.Fatalf("first TXT query returned %T", first.Message.Answers[0].Body)
	}
	firstTXT.TXT[0] = "mutated"
	first.Message.Answers[0].Header.TTL = 999
	first.Metadata.Answers[0].Server = serverThree
	secondTXT, ok := second.Message.Answers[0].Body.(*dnsmessage.TXTResource)
	if !ok {
		t.Fatalf("second TXT query returned %T", second.Message.Answers[0].Body)
	}
	if second.Message.Questions[0].Name.String() != "copy.test." ||
		secondTXT.TXT[0] != "first" ||
		second.Message.Answers[0].Header.TTL != 60 || second.Metadata.Answers[0].Server != serverOne {
		t.Fatal("message/question/body/metadata alias another result")
	}
	host, err := client.LookupHost(t.Context(), "copy.test")
	if err != nil {
		t.Fatal(err)
	}
	host.Addresses[0] = netip.MustParseAddr("203.0.113.1")
	host.Metadata.Answers[0].Server = serverThree
	otherHost, err := client.LookupHost(t.Context(), "copy.test")
	if err != nil || len(otherHost.Addresses) != 2 || otherHost.Metadata.Answers[0].Server != serverOne {
		t.Fatalf("host copies: %+v %v", otherHost, err)
	}
	for _, address := range otherHost.Addresses {
		if address == host.Addresses[0] {
			t.Fatal("host address slice aliases previous result")
		}
	}
	srv, err := client.LookupSRV(t.Context(), "_service._tcp.test")
	if err != nil {
		t.Fatal(err)
	}
	srv.Records[0].Target = "changed.invalid."
	srv.Records[0].Port = 1
	otherSRV, err := client.LookupSRV(t.Context(), "_service._tcp.test")
	if err != nil || otherSRV.Records[0].Target != "service.test." || otherSRV.Records[0].Port != 1389 {
		t.Fatalf("nested SRV pointers alias previous result: %+v %v", otherSRV, err)
	}
	snapshot := client.Snapshot()
	snapshot.Servers[0].Failures = 999
	snapshot.Servers[0].NextAttempt = time.Now().Add(time.Hour)
	requireHealthy(t, client)
}

func TestUDPTruncationFallsBackToSameServerTCP(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		if request.Network == "udp" {
			message := reply(request)
			message.Truncated = true
			message.Answers = []dnsmessage.Resource{resource("fallback.test.", dnsmessage.TypeA,
				&dnsmessage.AResource{A: [4]byte{203, 0, 113, 99}})}
			return pack(t, message), nil
		}
		return positive(t, request), nil
	})
	client := fixtureClient(t, f, nil)
	result, err := client.Query(t.Context(), "fallback.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{result, err})
	answer, ok := result.Message.Answers[0].Body.(*dnsmessage.AResource)
	if !ok || result.Message.Truncated || answer.A != [4]byte{192, 0, 2, 80} {
		t.Fatalf("returned truncated UDP data: %+v", result.Message)
	}
	udp, tcp := nextRequest(t, f), nextRequest(t, f)
	if udp.Network != "udp" || tcp.Network != "tcp" || udp.Server != tcp.Server ||
		!reflect.DeepEqual(udp.Message.Questions, tcp.Message.Questions) || f.calls.Load() != 2 {
		t.Fatalf("fallback escaped endpoint/question budget: %+v %+v calls=%d", udp, tcp, f.calls.Load())
	}
	requireDrained(t, client)
}

func TestMalformedResponsesAndWireLimitsNeverYieldPayload(t *testing.T) {
	for _, mode := range []string{
		"ID", "question name", "question type", "question class", "extra question",
		"not response", "opcode", "malformed body", "TCP ID", "TCP question", "TCP truncated", "records", "bytes",
	} {
		t.Run(mode, func(t *testing.T) {
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				message := reply(request)
				if strings.HasPrefix(mode, "TCP ") && request.Network == "udp" {
					message.Truncated = true
					return pack(t, message), nil
				}
				switch mode {
				case "ID", "TCP ID":
					message.ID++
				case "question name", "TCP question":
					message.Questions[0].Name = name("other.test.")
				case "question type":
					message.Questions[0].Type = dnsmessage.TypeAAAA
				case "question class":
					message.Questions[0].Class = dnsmessage.ClassCHAOS
				case "extra question":
					message.Questions = append(message.Questions, message.Questions[0])
				case "not response":
					message.Response = false
				case "opcode":
					message.OpCode = dnsmessage.OpCode(1)
				case "malformed body":
					packet := positive(t, request)
					return packet[:len(packet)-1], nil
				case "TCP truncated":
					message.Truncated = true
				case "records":
					message.Answers = []dnsmessage.Resource{resource("bounds.test.", dnsmessage.TypeA,
						&dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})}
					message.Additionals = []dnsmessage.Resource{resource("other.test.", dnsmessage.TypeTXT,
						&dnsmessage.TXTResource{TXT: []string{"counts across sections"}})}
				case "bytes":
					message.Answers = []dnsmessage.Resource{resource("bounds.test.", dnsmessage.TypeTXT,
						&dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", 200)}})}
				}

				return pack(t, message), nil
			})
			client := fixtureClient(t, f, func(o *dns.Options) {
				if mode == "records" {
					o.MaxRecords = 1
				}
				if mode == "bytes" {
					o.MaxMessageBytes = 128
				}
			})
			result, err := client.Query(t.Context(), "bounds.test", dnsmessage.TypeA)
			if err == nil || result.Message != nil {
				t.Fatalf("invalid wire yielded successful payload: %+v %v", result, err)
			}
			want := dns.ErrMalformed
			if mode == "records" || mode == "bytes" {
				want = dns.ErrCapacity
			}
			requireError(t, err, want)
			requireDrained(t, client)
		})
	}
}

func TestPerQuestionAndOwnerAttemptBounds(t *testing.T) {
	for _, test := range []struct {
		name       string
		operations int
		perQuery   int
		global     int
	}{
		{"question bound", 1, 2, 8},
		{"shared owner bound", 4, 3, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			release := make(chan struct{})
			f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
				select {
				case <-release:
					return positive(t, request), nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			})
			client := fixtureClient(t, f, func(o *dns.Options) {
				o.Servers = []netip.AddrPort{serverOne, serverTwo, serverThree}
				o.ConcurrentServers = test.perQuery
				o.MaxAttempts = test.global
			})
			done := make([]<-chan queryOutcome, test.operations)
			for i := range done {
				done[i] = startAQuery(t.Context(), client, fmt.Sprintf("bound%d.test", i))
			}
			nextRequest(t, f)
			nextRequest(t, f)
			snapshot := client.Snapshot()
			if snapshot.ActiveAttempts > test.global || (test.operations == 1 && snapshot.ActiveAttempts > test.perQuery) {
				t.Fatalf("active attempt limit exceeded behind barrier: %+v", snapshot)
			}
			close(release)
			successes := 0
			for _, operation := range done {
				outcome := finishQuery(t, operation)
				if outcome.err == nil {
					requirePositive(t, outcome)
					successes++
				} else if !errors.Is(outcome.err, dns.ErrCapacity) {
					t.Fatalf("bounded attempt admission failed unexpectedly: %v", outcome.err)
				}
			}
			if successes == 0 {
				t.Fatal("attempt capacity prevented all progress")
			}
			bound := test.global
			if test.operations == 1 {
				bound = test.perQuery
			}
			if int(f.peak.Load()) > bound {
				t.Fatalf("measured %d concurrent borrowed connections, bound %d", f.peak.Load(), bound)
			}
			requireDrained(t, client)
		})
	}
}

func TestOperationAdmissionRejectsWithoutWireOrHealthPenalty(t *testing.T) {
	release := make(chan struct{})
	f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
		select {
		case <-release:
			return positive(t, request), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	client := fixtureClient(t, f, func(o *dns.Options) { o.MaxOperations = 1 })
	first := startAQuery(t.Context(), client, "first.test")
	nextRequest(t, f)
	before := f.calls.Load()
	result, err := client.Query(t.Context(), "excess.test", dnsmessage.TypeA)
	requireError(t, err, dns.ErrCapacity)
	if result.Message != nil || f.calls.Load() != before || client.Snapshot().ActiveOperations != 1 {
		t.Fatal("excess operation queued or performed wire work")
	}
	host, err := client.LookupHost(t.Context(), "excess.test")
	requireError(t, err, dns.ErrCapacity)
	if len(host.Addresses) != 0 || f.calls.Load() != before {
		t.Fatal("host convenience bypassed operation admission")
	}
	close(release)
	requirePositive(t, finishQuery(t, first))
	requireHealthy(t, client)
	requireDrained(t, client)
	// Nested family work must reuse, not reacquire, the one operation slot.
	host, err = client.LookupHost(t.Context(), "host.test")
	if err != nil || len(host.Addresses) != 2 {
		t.Fatalf("nested families consumed public admission: %+v %v", host, err)
	}
}

func TestPositiveWinnerCancelsAndDrainsLoserWithoutHealthPenalty(t *testing.T) {
	loserStarted := make(chan struct{})
	loserCanceled := make(chan struct{})
	f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
		if request.Server == serverTwo {
			close(loserStarted)
			<-ctx.Done()
			close(loserCanceled)
			return nil, ctx.Err()
		}
		select {
		case <-loserStarted:
			return positive(t, request), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	client := fixtureClient(t, f, func(o *dns.Options) { o.Servers = []netip.AddrPort{serverOne, serverTwo} })
	result, err := client.Query(t.Context(), "winner.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{result, err})
	waitSignal(t, loserCanceled, "winner cancellation of losing attempt")
	requireDrained(t, client)
	requireHealthy(t, client)
}

func TestCallerCancellationDeadlineAndIndependentOwners(t *testing.T) {
	f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
		if request.Message.Questions[0].Name.String() == "blocked.test." {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return positive(t, request), nil
	})
	first := fixtureClient(t, f, nil)
	second := fixtureClient(t, f, nil)
	ctx, cancel := context.WithCancel(t.Context())
	done := startAQuery(ctx, first, "blocked.test")
	nextRequest(t, f)
	cancel()
	outcome := finishQuery(t, done)
	requireError(t, outcome.err, context.Canceled)
	if outcome.result.Message != nil {
		t.Fatal("canceled caller received payload")
	}
	requireDrained(t, first)
	requireHealthy(t, first)
	expired, cancelExpired := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancelExpired()
	before := f.calls.Load()
	_, err := first.Query(expired, "unused.test", dnsmessage.TypeA)
	requireError(t, err, context.DeadlineExceeded)
	if f.calls.Load() != before {
		t.Fatal("expired caller initiated wire work")
	}
	result, err := second.Query(t.Context(), "sibling.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{result, err})
	if closeErr := first.Close(t.Context()); closeErr != nil {
		t.Fatal(closeErr)
	}
	result, err = second.Query(t.Context(), "sibling.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{result, err})
	_, err = first.Query(t.Context(), "closed.test", dnsmessage.TypeA)
	requireError(t, err, dns.ErrClosed)
	requireError(t, first.SetServers([]netip.AddrPort{serverTwo}), dns.ErrClosed)
	if !first.Snapshot().Closed || second.Snapshot().Closed {
		t.Fatal("close ownership crossed clients")
	}
}
