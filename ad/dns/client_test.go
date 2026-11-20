package dns_test

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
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

func TestSetServersValidationIsAtomicAndCopiesInput(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		return positive(t, request), nil
	})
	client := fixtureClient(t, f, func(o *dns.Options) { o.MaxServers = 2 })
	initial := client.Snapshot()
	for _, endpoints := range [][]netip.AddrPort{nil, {{}}, {netip.MustParseAddrPort("192.0.2.1:0")}} {
		requireError(t, client.SetServers(endpoints), dns.ErrInvalidOptions)
		if !reflect.DeepEqual(initial, client.Snapshot()) {
			t.Fatal("invalid replacement changed topology")
		}
	}
	requireError(t, client.SetServers([]netip.AddrPort{serverOne, serverTwo, serverThree}), dns.ErrCapacity)
	if !reflect.DeepEqual(initial, client.Snapshot()) {
		t.Fatal("overflow replacement changed/truncated topology")
	}
	replacement := []netip.AddrPort{serverTwo}
	if err := client.SetServers(replacement); err != nil {
		t.Fatal(err)
	}
	replacement[0] = serverThree
	snapshot := client.Snapshot()
	if snapshot.Generation <= initial.Generation || len(snapshot.Servers) != 1 || snapshot.Servers[0].Server != serverTwo {
		t.Fatalf("replacement not copied/published atomically: %+v", snapshot)
	}
	if f.calls.Load() != 0 {
		t.Fatal("SetServers performed wire I/O")
	}
	result, err := client.Query(t.Context(), "new.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{result, err})
	if result.Metadata.Answers[0].Server != serverTwo {
		t.Fatal("new query used removed endpoint")
	}
}

// This fixture deliberately returns a late successful reply after cancellation.
// Retirement publication must rely on endpoint tokens, not dialer cooperation.
func TestSetServersRetainedRemovedAndReintroducedTokensWithoutReplay(t *testing.T) {
	for _, mode := range []string{"retained", "removed", "reintroduced"} {
		t.Run(mode, func(t *testing.T) {
			release := make(chan struct{})
			started := make(chan struct{})
			var calls atomic.Int32
			var workers sync.WaitGroup
			var connsMu sync.Mutex
			var conns []net.Conn
			t.Cleanup(func() {
				select {
				case <-release:
				default:
					close(release)
				}
				connsMu.Lock()
				for _, conn := range conns {
					_ = conn.Close()
				}
				connsMu.Unlock()
				workers.Wait()
			})
			dial := func(_ context.Context, network, address string) (net.Conn, error) {
				if network != "udp" || address != serverOne.String() {
					t.Errorf("pinned query replayed on %s %s", network, address)
					return nil, errors.New("unexpected replay")
				}
				calls.Add(1)
				raw, peer := net.Pipe()
				connsMu.Lock()
				conns = append(conns, raw, peer)
				connsMu.Unlock()
				workers.Go(func() {
					defer func() { _ = peer.Close() }()
					packet := make([]byte, 4096)
					n, err := peer.Read(packet)
					if err != nil {
						return
					}
					var query dnsmessage.Message
					if err := query.Unpack(packet[:n]); err != nil {
						t.Error(err)
						return
					}
					close(started)
					<-release
					_, _ = peer.Write(positive(t, wireRequest{Message: query, Server: serverOne, Network: "udp"}))
				})
				return raw, nil
			}
			client, err := dns.New(dns.Options{Servers: []netip.AddrPort{serverOne}, DialContext: dial, Timeout: fixtureTimeout})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				select {
				case <-release:
				default:
					close(release)
				}
				ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
				defer cancel()
				if err := client.Close(ctx); err != nil {
					t.Error(err)
				}
			})
			oldGeneration := client.Snapshot().Generation
			done := startAQuery(t.Context(), client, "pinned.test")
			waitSignal(t, started, "blocked old-generation reply")
			endpoints := []netip.AddrPort{serverOne, serverTwo}
			if mode != "retained" {
				endpoints = []netip.AddrPort{serverTwo}
			}
			if err := client.SetServers(endpoints); err != nil {
				t.Fatal(err)
			}
			if mode == "reintroduced" {
				if err := client.SetServers([]netip.AddrPort{serverOne, serverTwo}); err != nil {
					t.Fatal(err)
				}
			}
			close(release)
			outcome := finishQuery(t, done)
			if mode == "retained" {
				requirePositive(t, outcome)
				if outcome.result.Generation != oldGeneration {
					t.Fatalf("retained result relabeled with new plan: %+v", outcome.result.Metadata)
				}
			} else {
				requireError(t, outcome.err, dns.ErrTopologyChanged)
				if outcome.result.Message != nil {
					t.Fatal("removed/reintroduced endpoint published stale payload")
				}
			}
			if calls.Load() != 1 {
				t.Fatalf("topology replacement transparently replayed query: %d", calls.Load())
			}
			requireHealthy(t, client)
			requireDrained(t, client)
		})
	}
}

func TestCloseExpiredContextThenRetryUncooperativeBorrowedDial(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	client, err := dns.New(dns.Options{
		Servers: []netip.AddrPort{serverOne},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			close(entered)
			<-release
			return nil, errors.New("borrowed dial released")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		once.Do(func() { close(release) })
		ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
		defer cancel()
		if closeErr := client.Close(ctx); closeErr != nil {
			t.Error(closeErr)
		}
	})
	siblingFixture := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		return positive(t, request), nil
	})
	sibling := fixtureClient(t, siblingFixture, nil)
	done := startAQuery(t.Context(), client, "blocked.test")
	waitSignal(t, entered, "uncooperative borrowed dial")
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	err = client.Close(expired)
	requireError(t, err, dns.ErrCleanupIncomplete)
	requireError(t, err, context.DeadlineExceeded)
	if !client.Snapshot().Closed {
		t.Fatal("incomplete cleanup did not stop admission")
	}
	_, err = client.Query(t.Context(), "new.test", dnsmessage.TypeA)
	requireError(t, err, dns.ErrClosed)
	result, err := sibling.Query(t.Context(), "sibling.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{result, err})
	once.Do(func() { close(release) })
	outcome := finishQuery(t, done)
	if outcome.err == nil || outcome.result.Message != nil {
		t.Fatal("closed owner published blocked query")
	}
	ctx, cancelDrain := context.WithTimeout(t.Context(), fixtureTimeout)
	defer cancelDrain()
	if closeErr := client.Close(ctx); closeErr != nil {
		t.Fatalf("retry failed to finish drain: %v", closeErr)
	}
	requireDrained(t, client)
	if closeErr := client.Close(ctx); closeErr != nil {
		t.Fatal("Close is not idempotent:", closeErr)
	}
	result, err = sibling.Query(t.Context(), "sibling.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{result, err})
}

func TestIncompleteTCPFrameCannotReturnUDPSubset(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		if request.Network == "udp" {
			message := reply(request)
			message.Truncated = true
			return pack(t, message), nil
		}
		return positive(t, request), nil
	})
	f.shortTCP = true
	client := fixtureClient(t, f, nil)
	result, err := client.Query(t.Context(), "short.test", dnsmessage.TypeA)
	if err == nil || result.Message != nil {
		t.Fatalf("short length-prefixed TCP frame yielded response: %+v %v", result, err)
	}
	requireError(t, err, dns.ErrUnavailable)
	if f.calls.Load() != 2 {
		t.Fatalf("short frame did not exercise UDP/TCP: calls=%d", f.calls.Load())
	}
	requireDrained(t, client)
}

type stubbornConn struct {
	entered chan struct{}
	release <-chan struct{}
	once    sync.Once
	closed  atomic.Int32
}

func (c *stubbornConn) Read([]byte) (int, error) {
	c.once.Do(func() { close(c.entered) })
	<-c.release
	return 0, io.EOF
}

func (c *stubbornConn) Write(packet []byte) (int, error) { return len(packet), nil }
func (c *stubbornConn) Close() error                     { c.closed.Add(1); return nil }
func (c *stubbornConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}

func (c *stubbornConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
}
func (c *stubbornConn) SetDeadline(time.Time) error      { return nil }
func (c *stubbornConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubbornConn) SetWriteDeadline(time.Time) error { return nil }

func TestCloseExpiredContextThenRetryUncooperativeBorrowedConnection(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	conn := &stubbornConn{entered: make(chan struct{}), release: release}
	client, err := dns.New(dns.Options{
		Servers: []netip.AddrPort{serverOne},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return conn, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(release) })
		ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
		defer cancel()
		if err := client.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	done := startAQuery(t.Context(), client, "blocked.test")
	waitSignal(t, conn.entered, "borrowed connection read")
	expired, cancelExpired := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancelExpired()
	requireError(t, client.Close(expired), dns.ErrCleanupIncomplete)
	if !client.Snapshot().Closed {
		t.Fatal("incomplete connection drain left admission open")
	}
	releaseOnce.Do(func() { close(release) })
	outcome := finishQuery(t, done)
	if outcome.err == nil || outcome.result.Message != nil {
		t.Fatalf("closed owner returned borrowed connection data: %+v %v", outcome.result, outcome.err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), fixtureTimeout)
	defer cancel()
	if err := client.Close(ctx); err != nil {
		t.Fatalf("retry could not join borrowed connection: %v", err)
	}
	if conn.closed.Load() == 0 {
		t.Fatal("owner never closed its acquired connection")
	}
	requireDrained(t, client)
}

func TestNativeLoopbackUDPAndTCPFallback(t *testing.T) {
	var tcp net.Listener
	var udp net.PacketConn
	var listenErr error
	for range 64 {
		number, randomErr := rand.Int(rand.Reader, big.NewInt(40000))
		if randomErr != nil {
			t.Fatal(randomErr)
		}
		address := fmt.Sprintf("127.0.0.1:%d", 20000+number.Int64())
		udp, listenErr = net.ListenPacket("udp4", address)
		if listenErr != nil {
			t.Logf("retrying paired fixture UDP reservation: %v", listenErr)
			continue
		}
		tcp, listenErr = net.Listen("tcp4", address)
		if listenErr == nil {
			break
		}
		if cleanupErr := udp.Close(); cleanupErr != nil {
			t.Fatal(cleanupErr)
		}
		t.Logf("retrying paired fixture TCP reservation: %v", listenErr)
	}
	if listenErr != nil || tcp == nil || udp == nil {
		t.Fatalf("no common loopback TCP/UDP port after 64 randomized attempts: %v", listenErr)
	}
	endpoint := netip.MustParseAddrPort(tcp.Addr().String())
	var workers sync.WaitGroup
	var acceptedMu sync.Mutex
	var accepted net.Conn
	t.Cleanup(func() {
		_ = tcp.Close()
		_ = udp.Close()
		acceptedMu.Lock()
		if accepted != nil {
			_ = accepted.Close()
		}
		acceptedMu.Unlock()
		done := make(chan struct{})
		go func() { workers.Wait(); close(done) }()
		waitSignal(t, done, "native UDP/TCP fixture cleanup")
	})
	workers.Go(func() {
		packet := make([]byte, 65535)
		n, source, err := udp.ReadFrom(packet)
		if err != nil {
			return
		}
		var query dnsmessage.Message
		if err := query.Unpack(packet[:n]); err != nil {
			t.Error(err)
			return
		}
		request := wireRequest{Network: "udp", Server: endpoint, Message: query}
		message := reply(request)
		message.Truncated = true
		_, _ = udp.WriteTo(pack(t, message), source)
	})
	workers.Go(func() {
		conn, err := tcp.Accept()
		if err != nil {
			return
		}
		acceptedMu.Lock()
		accepted = conn
		acceptedMu.Unlock()
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(fixtureTimeout))
		packet, readErr := readFixtureTCPPacket(conn)
		if readErr != nil {
			return
		}
		var query dnsmessage.Message
		if err := query.Unpack(packet); err != nil {
			t.Error(err)
			return
		}
		response := positive(t, wireRequest{Network: "tcp", Server: endpoint, Message: query})
		size, ok := fixtureTCPSize(t, len(response))
		if !ok {
			return
		}
		_, _ = conn.Write(append(size[:], response...))
	})
	client, err := dns.New(dns.Options{Servers: []netip.AddrPort{endpoint}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
		defer cancel()
		if closeErr := client.Close(ctx); closeErr != nil {
			t.Error(closeErr)
		}
	})
	result, err := client.Query(t.Context(), "native.test", dnsmessage.TypeA)
	requirePositive(t, queryOutcome{result, err})
	if result.Metadata.Answers[0].Server != endpoint || result.Message.Truncated {
		t.Fatalf("native fallback lost endpoint or completeness: %+v", result)
	}
	requireDrained(t, client)
}

func TestAttemptTimeoutRetainsCauseAndIsHealthEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
			if request.Server == serverOne {
				return negative(t, request, dnsmessage.RCodeNameError, true), nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		})
		client := fixtureClient(t, f, func(o *dns.Options) {
			o.Servers = []netip.AddrPort{serverOne, serverTwo}
			o.AttemptTimeout = 100 * time.Millisecond
			o.Timeout = time.Second
		})
		result, err := client.Query(t.Context(), "timeout.test", dnsmessage.TypeA)
		requireError(t, err, dns.ErrUnavailable)
		requireError(t, err, context.DeadlineExceeded)
		if result.Message != nil {
			t.Fatal("one timeout and one negative yielded absence")
		}
		var failure *dns.Failure
		if !errors.As(err, &failure) || failure.Stage == "" || !failure.Server.IsValid() {
			t.Fatalf("aggregate lost structured per-server causes: %v", err)
		}
		for _, endpoint := range client.Snapshot().Servers {
			if endpoint.Server == serverOne && endpoint.Failures != 0 {
				t.Fatal("definitive negative penalized healthy service")
			}
			if endpoint.Server == serverTwo && endpoint.Failures == 0 {
				t.Fatal("actual attempt deadline omitted health evidence")
			}
		}
		requireDrained(t, client)
	})
}

func TestNegativeResponsesAreAlsoFreshPerInvocation(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		return negative(t, request, dnsmessage.RCodeNameError, true), nil
	})
	client := fixtureClient(t, f, nil)
	for i := 0; i < 3; i++ {
		result, err := client.Query(t.Context(), "negative.test", dnsmessage.TypeA)
		requireError(t, err, dns.ErrNotFound)
		if result.Message != nil || f.calls.Load() != int32(i+1) {
			t.Fatalf("negative application answer reused: calls=%d err=%v", f.calls.Load(), err)
		}
	}
	requireHealthy(t, client)
}

func TestHostContributorsAreRecheckedAfterServerReplacement(t *testing.T) {
	for _, retained := range []bool{true, false} {
		t.Run(fmt.Sprintf("retained=%t", retained), func(t *testing.T) {
			aDelivered := make(chan struct{})
			releaseAAAA := make(chan struct{})
			var releaseOnce sync.Once
			t.Cleanup(func() { releaseOnce.Do(func() { close(releaseAAAA) }) })
			f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
				if request.Message.Questions[0].Type == dnsmessage.TypeAAAA {
					select {
					case <-releaseAAAA:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}

				return positive(t, request), nil
			})
			f.afterReply = func(request wireRequest) {
				if request.Message.Questions[0].Type == dnsmessage.TypeA {
					close(aDelivered)
				}
			}
			client := fixtureClient(t, f, nil)
			type hostOutcome struct {
				result dns.HostResult
				err    error
			}
			done := make(chan hostOutcome, 1)
			go func() {
				result, err := client.LookupHost(t.Context(), "host.test")
				done <- hostOutcome{result, err}
			}()
			waitSignal(t, aDelivered, "first family contribution")
			nextRequest(t, f)
			nextRequest(t, f)
			generation := client.Snapshot().Generation
			endpoints := []netip.AddrPort{serverTwo}
			if retained {
				endpoints = []netip.AddrPort{serverOne, serverTwo}
			}
			if err := client.SetServers(endpoints); err != nil {
				t.Fatal(err)
			}
			releaseOnce.Do(func() { close(releaseAAAA) })
			select {
			case outcome := <-done:
				if !retained {
					requireError(t, outcome.err, dns.ErrTopologyChanged)
					if len(outcome.result.Addresses) != 0 {
						t.Fatal("retired family contributor yielded partial host")
					}
					break
				}
				if outcome.err != nil || len(outcome.result.Addresses) != 2 || outcome.result.Generation != generation {
					t.Fatalf("retained family pool rejected or repinned: %+v %v", outcome.result, outcome.err)
				}
				for _, answer := range outcome.result.Answers {
					if answer.Generation != generation || answer.Server != serverOne {
						t.Fatalf("families used different topology pools: %+v", outcome.result.Metadata)
					}
				}
			case <-time.After(fixtureTimeout):
				t.Fatal("host replacement operation did not drain")
			}
			if f.calls.Load() != 2 {
				t.Fatalf("host replacement transparently replayed: %d", f.calls.Load())
			}
			requireHealthy(t, client)
			requireDrained(t, client)
		})
	}
}

func TestPositiveRRsetsFromDifferentServersAreNotMerged(t *testing.T) {
	release := make(chan struct{})
	f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		last := byte(1)
		if request.Server == serverTwo {
			last = 2
		}
		message := reply(request)
		message.Answers = []dnsmessage.Resource{resource("view.test.", dnsmessage.TypeA,
			&dnsmessage.AResource{A: [4]byte{192, 0, 2, last}})}
		return pack(t, message), nil
	})
	client := fixtureClient(t, f, func(o *dns.Options) { o.Servers = []netip.AddrPort{serverOne, serverTwo} })
	done := startAQuery(t.Context(), client, "view.test")
	nextRequest(t, f)
	nextRequest(t, f)
	close(release)
	outcome := finishQuery(t, done)
	requirePositive(t, outcome)
	if len(outcome.result.Message.Answers) != 1 {
		t.Fatalf("competing DNS views were merged: %+v", outcome.result.Message.Answers)
	}
	last := byte(1)
	if outcome.result.Metadata.Answers[0].Server == serverTwo {
		last = 2
	}
	answer, ok := outcome.result.Message.Answers[0].Body.(*dnsmessage.AResource)
	if !ok || answer.A[3] != last {
		t.Fatal("answer data did not belong to reported winning endpoint")
	}
	requireDrained(t, client)
	requireHealthy(t, client)
}

func requireNoAbsenceSentinel(t *testing.T, err error) {
	t.Helper()
	for _, sentinel := range []error{dns.ErrNoData, dns.ErrNotFound} {
		if errors.Is(err, sentinel) {
			t.Errorf("non-absence result matches %v: %v", sentinel, err)
		}
	}
}

func TestNegativeReassessmentHostProvisionalNODATAAndFailedServer(t *testing.T) {
	for _, failure := range []string{"SERVFAIL", "timeout"} {
		t.Run(failure, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
					if request.Message.Questions[0].Type == dnsmessage.TypeAAAA {
						return positive(t, request), nil
					}
					if request.Server == serverOne {
						return negative(t, request, dnsmessage.RCodeSuccess, true), nil
					}
					if failure == "timeout" {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return negative(t, request, dnsmessage.RCodeServerFailure, false), nil
				})
				client := fixtureClient(t, f, func(o *dns.Options) {
					o.Servers = []netip.AddrPort{serverOne, serverTwo}
					o.AttemptTimeout = 100 * time.Millisecond
					o.Timeout = time.Second
				})
				result, err := client.LookupHost(t.Context(), "incomplete.test")
				if err != nil {
					t.Errorf("A provisional NODATA plus %s and AAAA positive: want success, got %v; addresses=%v",
						failure, err, result.Addresses)
				}
				if len(result.Addresses) != 1 || !result.Addresses[0].Is6() || len(result.Issues) == 0 {
					t.Errorf("lost IPv6 addresses or failed A evidence: %+v err=%v", result, err)
				}
				requireNoAbsenceSentinel(t, err)
				requireDrained(t, client)
			})
		})
	}
}

func TestNegativeReassessmentQueryMixedFailureHasNoAbsenceSentinel(t *testing.T) {
	for _, code := range []dnsmessage.RCode{dnsmessage.RCodeNameError, dnsmessage.RCodeSuccess} {
		for _, failure := range []string{"transport", "protocol"} {
			t.Run(fmt.Sprintf("negative=%d/%s", code, failure), func(t *testing.T) {
				negativeDelivered := make(chan struct{})
				f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
					if request.Server == serverOne {
						return negative(t, request, code, true), nil
					}
					select {
					case <-negativeDelivered:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					if failure == "transport" {
						return nil, io.ErrUnexpectedEOF
					}
					message := reply(request)
					message.ID++
					return pack(t, message), nil
				})
				f.afterReply = func(request wireRequest) {
					if request.Server == serverOne {
						close(negativeDelivered)
					}
				}
				client := fixtureClient(t, f, func(o *dns.Options) {
					o.Servers = []netip.AddrPort{serverOne, serverTwo}
				})
				result, err := client.Query(t.Context(), "mixed.test", dnsmessage.TypeA)
				if !errors.Is(err, dns.ErrUnavailable) {
					t.Errorf("mixed negative and %s: want ErrUnavailable, got %v", failure, err)
				}
				requireNoAbsenceSentinel(t, err)
				if result.Message != nil {
					t.Errorf("mixed negative/failure returned payload: %+v", result.Message)
				}
				if f.calls.Load() != 2 {
					t.Errorf("mixed fixture did not examine both endpoints: calls=%d", f.calls.Load())
				}
				requireDrained(t, client)
			})
		}
	}
}

func TestIPv4FirstConflictingAAAANXDOMAINRemainsDiagnostic(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		if request.Message.Questions[0].Type == dnsmessage.TypeAAAA {
			return negative(t, request, dnsmessage.RCodeNameError, true), nil
		}
		return positive(t, request), nil
	})
	client := fixtureClient(t, f, nil)
	result, err := client.LookupHost(t.Context(), "conflicting.test")
	if err != nil {
		t.Errorf("A-positive/AAAA-NXDOMAIN: want IPv4-first success, got %v", err)
	}
	requireNoAbsenceSentinel(t, err)
	if len(result.Addresses) != 1 || !result.Addresses[0].Is4() || len(result.Issues) == 0 {
		t.Errorf("lost IPv4 result or conflicting negative evidence: %+v", result)
	}
	requireDrained(t, client)
}

func TestNegativeReassessmentRetiredNegativeContributorCannotPublishAbsence(t *testing.T) {
	for _, code := range []dnsmessage.RCode{dnsmessage.RCodeNameError, dnsmessage.RCodeSuccess} {
		t.Run(fmt.Sprintf("negative=%d", code), func(t *testing.T) {
			firstDelivered := make(chan struct{})
			releaseSecond := make(chan struct{})
			var releaseOnce sync.Once
			t.Cleanup(func() { releaseOnce.Do(func() { close(releaseSecond) }) })
			f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
				if request.Server == serverTwo {
					select {
					case <-releaseSecond:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return negative(t, request, code, true), nil
			})
			f.afterReply = func(request wireRequest) {
				if request.Server == serverOne {
					close(firstDelivered)
				}
			}
			client := fixtureClient(t, f, func(o *dns.Options) {
				o.Servers = []netip.AddrPort{serverOne, serverTwo}
			})
			done := startAQuery(t.Context(), client, "retired.test")
			waitSignal(t, firstDelivered, "first provisional negative delivery")
			nextRequest(t, f)
			nextRequest(t, f)
			if err := client.SetServers([]netip.AddrPort{serverTwo}); err != nil {
				t.Fatal(err)
			}
			releaseOnce.Do(func() { close(releaseSecond) })
			outcome := finishQuery(t, done)
			if !errors.Is(outcome.err, dns.ErrTopologyChanged) {
				t.Errorf("retired negative contributor: want ErrTopologyChanged, got %v", outcome.err)
			}
			requireNoAbsenceSentinel(t, outcome.err)
			if outcome.result.Message != nil {
				t.Errorf("retired negative contributor returned payload: %+v", outcome.result.Message)
			}
			if f.calls.Load() != 2 {
				t.Errorf("retirement replayed pinned negative query: calls=%d", f.calls.Load())
			}
			requireHealthy(t, client)
			requireDrained(t, client)
		})
	}
}

func TestNegativeReassessmentSamePacketAliasChainUsesTerminalRecords(t *testing.T) {
	for _, lookup := range []string{"host", "SRV"} {
		t.Run(lookup, func(t *testing.T) {
			original := "inline.test."
			if lookup == "SRV" {
				original = "_service._tcp.inline.test."
			}
			terminal := "terminal.external.example."
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				question := request.Message.Questions[0]
				if question.Name.String() != original {
					t.Errorf("same-packet terminal records caused extra target query: %s type=%d",
						question.Name.String(), question.Type)
					return positive(t, request), nil
				}
				var terminalMessage dnsmessage.Message
				if err := terminalMessage.Unpack(positive(t, request)); err != nil {
					t.Error(err)
					return nil, err
				}
				terminalRecord := terminalMessage.Answers[0]
				terminalRecord.Header.Name = name(terminal)
				message := reply(request)
				message.Answers = []dnsmessage.Resource{
					terminalRecord,
					resource(original, dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name("hop.external.example.")}),
					resource("hop.external.example.", dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name(terminal)}),
				}
				return pack(t, message), nil
			})
			client := fixtureClient(t, f, nil)
			wantCalls := int32(2)
			switch lookup {
			case "host":
				result, err := client.LookupHost(t.Context(), original)
				if err != nil || result.Canonical != terminal || len(result.Addresses) != 2 {
					t.Errorf("inline host chain/terminal records: want canonical=%s and 2 addresses; got %+v err=%v",
						terminal, result, err)
				}
			default:
				wantCalls = 1
				result, err := client.LookupSRV(t.Context(), original)
				if err != nil || result.Canonical != terminal || len(result.Records) != 1 {
					t.Errorf("inline SRV chain/terminal records: want canonical=%s and 1 record; got %+v err=%v",
						terminal, result, err)
				} else if record := result.Records[0]; record.Target != "service.test." ||
					record.Port != 1389 || record.Priority != 7 || record.Weight != 11 {
					t.Errorf("inline terminal SRV fields changed: %+v", record)
				}
			}
			if f.calls.Load() != wantCalls {
				t.Errorf("same-packet alias chain: want %d questions, got %d", wantCalls, f.calls.Load())
			}
			requireDrained(t, client)
		})
	}
}

func TestNegativeReassessmentExternalAliasNXDOMAINUsesTerminalSOA(t *testing.T) {
	for _, proofZone := range []string{"external.example.", "test."} {
		t.Run("proof="+proofZone, func(t *testing.T) {
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				message := reply(request)
				message.RCode = dnsmessage.RCodeNameError
				message.Answers = []dnsmessage.Resource{
					resource("alias.test.", dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name("hop.external.example.")}),
					resource("hop.external.example.", dnsmessage.TypeCNAME,
						&dnsmessage.CNAMEResource{CNAME: name("missing.external.example.")}),
				}
				message.Authorities = []dnsmessage.Resource{resource(proofZone, dnsmessage.TypeSOA,
					&dnsmessage.SOAResource{NS: name("ns." + proofZone), MBox: name("admin." + proofZone), Serial: 1, MinTTL: 60})}
				return pack(t, message), nil
			})
			client := fixtureClient(t, f, nil)
			result, err := client.Query(t.Context(), "alias.test", dnsmessage.TypeA)
			if proofZone == "external.example." {
				if !errors.Is(err, dns.ErrNotFound) || errors.Is(err, dns.ErrUnavailable) || errors.Is(err, dns.ErrNoData) {
					t.Errorf("terminal SOA must prove external CNAME NXDOMAIN: got %v", err)
				}
			} else {
				if !errors.Is(err, dns.ErrUnavailable) {
					t.Errorf("origin SOA cannot prove missing external terminal: want ErrUnavailable, got %v", err)
				}
				requireNoAbsenceSentinel(t, err)
			}
			if result.Message != nil || f.calls.Load() != 1 {
				t.Errorf("NXDOMAIN alias query returned positive payload or followed target: payload=%+v calls=%d",
					result.Message, f.calls.Load())
			}
			requireDrained(t, client)
		})
	}
}

func TestSOANegativeProofRequiresLabelAncestryINETAndRecursion(t *testing.T) {
	for _, code := range []dnsmessage.RCode{dnsmessage.RCodeNameError, dnsmessage.RCodeSuccess} {
		for _, test := range []struct {
			label string
			zone  string
			class dnsmessage.Class
			ra    bool
			valid bool
		}{
			{"parent zone", "child.test.", dnsmessage.ClassINET, true, true},
			{"exact owner", "deep.child.test.", dnsmessage.ClassINET, true, true},
			{"root zone", ".", dnsmessage.ClassINET, true, true},
			{"text suffix not label ancestor", "ild.test.", dnsmessage.ClassINET, true, false},
			{"descendant not ancestor", "leaf.deep.child.test.", dnsmessage.ClassINET, true, false},
			{"non-IN SOA", "child.test.", dnsmessage.ClassCHAOS, true, false},
			{"recursion unavailable", "child.test.", dnsmessage.ClassINET, false, false},
		} {
			t.Run(fmt.Sprintf("negative=%d/%s", code, test.label), func(t *testing.T) {
				f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
					message := reply(request)
					message.RCode = code
					message.RecursionAvailable = test.ra
					proof := resource(test.zone, dnsmessage.TypeSOA, &dnsmessage.SOAResource{
						NS: name("ns.test."), MBox: name("admin.test."), Serial: 1, MinTTL: 60,
					})
					proof.Header.Class = test.class
					message.Authorities = []dnsmessage.Resource{proof}
					return pack(t, message), nil
				})
				client := fixtureClient(t, f, nil)
				result, err := client.Query(t.Context(), "deep.child.test", dnsmessage.TypeA)
				if test.valid {
					want := dns.ErrNoData
					if code == dnsmessage.RCodeNameError {
						want = dns.ErrNotFound
					}
					requireError(t, err, want)
					if errors.Is(err, dns.ErrUnavailable) {
						t.Errorf("valid negative proof matches unavailability: %v", err)
					}
					requireHealthy(t, client)
				} else {
					requireError(t, err, dns.ErrUnavailable)
					requireNoAbsenceSentinel(t, err)
				}
				if result.Message != nil || f.calls.Load() != 1 {
					t.Errorf("SOA proof validation returned payload or extra work: payload=%+v calls=%d",
						result.Message, f.calls.Load())
				}
				requireDrained(t, client)
			})
		}
	}
}

func TestIdenticalCNAMERecordsDoNotConsumeDuplicateAliasSteps(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		message := reply(request)
		alias := resource("duplicates.test.", dnsmessage.TypeCNAME,
			&dnsmessage.CNAMEResource{CNAME: name("terminal.test.")})
		var terminal dnsmessage.Resource
		if request.Message.Questions[0].Type == dnsmessage.TypeA {
			terminal = resource("terminal.test.", dnsmessage.TypeA, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 80}})
		} else {
			terminal = resource("terminal.test.", dnsmessage.TypeAAAA,
				&dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::80").As16()})
		}
		message.Answers = []dnsmessage.Resource{alias, alias, terminal}
		return pack(t, message), nil
	})
	client := fixtureClient(t, f, func(o *dns.Options) { o.MaxAliases = 2 })
	result, err := client.LookupHost(t.Context(), "duplicates.test")
	if err != nil || result.Canonical != "terminal.test." || len(result.Addresses) != 2 || f.calls.Load() != 2 {
		t.Fatalf("identical CNAME duplicates were conflicting, double charged, or requeried: %+v err=%v calls=%d",
			result, err, f.calls.Load())
	}
	requireDrained(t, client)
}

func TestInPacketAliasLoopsFailWithoutTargetQueriesOrSubsets(t *testing.T) {
	for _, lookup := range []string{"host", "SRV"} {
		t.Run(lookup, func(t *testing.T) {
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				owner := request.Message.Questions[0].Name.String()
				message := reply(request)
				message.Answers = []dnsmessage.Resource{
					resource(owner, dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name("loop.test.")}),
					resource("loop.test.", dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name(owner)}),
				}
				return pack(t, message), nil
			})
			client := fixtureClient(t, f, nil)
			if lookup == "host" {
				result, err := client.LookupHost(t.Context(), "cyclic.test")
				if err == nil || len(result.Addresses) != 0 {
					t.Errorf("in-packet host cycle yielded subset/success: %+v err=%v", result, err)
				}
			} else {
				result, err := client.LookupSRV(t.Context(), "_service._tcp.cyclic.test")
				if err == nil || len(result.Records) != 0 {
					t.Errorf("in-packet SRV cycle yielded subset/success: %+v err=%v", result, err)
				}
			}
			for len(f.requests) > 0 {
				if request := nextRequest(t, f); request.Message.Questions[0].Name.String() == "loop.test." {
					t.Errorf("validated in-packet cycle caused extra target query: %+v", request.Message.Questions)
				}
			}
			if f.calls.Load() > 2 {
				t.Errorf("in-packet cycle used unbounded family/alias work: %d", f.calls.Load())
			}
			requireDrained(t, client)
		})
	}
}

func TestHostAliasBudgetIsSharedAcrossFamilies(t *testing.T) {
	for _, limit := range []int{3, 4} {
		t.Run(fmt.Sprintf("MaxAliases=%d", limit), func(t *testing.T) {
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				message := reply(request)
				var terminal dnsmessage.Resource
				if request.Message.Questions[0].Type == dnsmessage.TypeA {
					terminal = resource("terminal.test.", dnsmessage.TypeA, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 80}})
				} else {
					terminal = resource("terminal.test.", dnsmessage.TypeAAAA,
						&dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::80").As16()})
				}
				message.Answers = []dnsmessage.Resource{
					resource("budget.test.", dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name("middle.test.")}),
					resource("middle.test.", dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name("terminal.test.")}),
					terminal,
				}
				return pack(t, message), nil
			})
			client := fixtureClient(t, f, func(o *dns.Options) { o.MaxAliases = limit })
			result, err := client.LookupHost(t.Context(), "budget.test")
			if limit == 3 {
				requireError(t, err, dns.ErrCapacity)
				if len(result.Addresses) != 0 {
					t.Errorf("shared alias budget returned partial host: %+v", result)
				}
			} else if err != nil || len(result.Addresses) != 2 || result.Canonical != "terminal.test." {
				t.Errorf("exact combined alias budget rejected complete families: %+v err=%v", result, err)
			}
			if f.calls.Load() != 2 {
				t.Errorf("in-packet family alias accounting added target wire work: calls=%d", f.calls.Load())
			}
			requireDrained(t, client)
		})
	}
}

func TestOldHealthCompletionCannotOverwriteNewerPositiveEvidence(t *testing.T) {
	for _, failure := range []string{"transport", "protocol", "timeout"} {
		t.Run(failure, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				oldStarted := make(chan struct{})
				releaseOld := make(chan struct{})
				var releaseOnce sync.Once
				t.Cleanup(func() { releaseOnce.Do(func() { close(releaseOld) }) })
				f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
					if request.Message.Questions[0].Name.String() != "older.test." {
						return positive(t, request), nil
					}
					close(oldStarted)
					select {
					case <-releaseOld:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					if failure == "transport" {
						return nil, io.ErrUnexpectedEOF
					}
					if failure == "timeout" {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					message := reply(request)
					message.ID++
					return pack(t, message), nil
				})
				client := fixtureClient(t, f, func(o *dns.Options) {
					if failure == "timeout" {
						o.AttemptTimeout = 100 * time.Millisecond
					}
				})
				old := startAQuery(t.Context(), client, "older.test")
				waitSignal(t, oldStarted, "older health-producing attempt")
				newer, err := client.Query(t.Context(), "newer.test", dnsmessage.TypeA)
				requirePositive(t, queryOutcome{newer, err})
				requireHealthy(t, client)
				releaseOnce.Do(func() { close(releaseOld) })
				outcome := finishQuery(t, old)
				requireError(t, outcome.err, dns.ErrUnavailable)
				if outcome.result.Message != nil {
					t.Fatal("older failing operation returned payload")
				}
				requireHealthy(t, client)
				if f.calls.Load() != 2 {
					t.Errorf("health ordering fixture did not perform independent operations: calls=%d", f.calls.Load())
				}
				requireDrained(t, client)
			})
		})
	}
}

func TestMalformedServerResponseNamesDoNotMatchInvalidOptions(t *testing.T) {
	for _, lookup := range []string{"host alias", "SRV alias", "SRV target"} {
		for _, target := range []string{"bad name.test.", "caf\u00e9.test."} {
			t.Run(fmt.Sprintf("%s/target=%q", lookup, target), func(t *testing.T) {
				f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
					question := request.Message.Questions[0]
					message := reply(request)
					if lookup == "SRV target" {
						message.Answers = []dnsmessage.Resource{resource(question.Name.String(), dnsmessage.TypeSRV,
							&dnsmessage.SRVResource{Target: name(target), Port: 1389, Priority: 7, Weight: 11})}
					} else {
						message.Answers = []dnsmessage.Resource{resource(question.Name.String(), dnsmessage.TypeCNAME,
							&dnsmessage.CNAMEResource{CNAME: name(target)})}
					}
					return pack(t, message), nil
				})
				client := fixtureClient(t, f, nil)
				var err error
				if lookup == "host alias" {
					var result dns.HostResult
					result, err = client.LookupHost(t.Context(), "valid.test")
					if len(result.Addresses) != 0 {
						t.Errorf("malformed server alias yielded host subset: %+v", result)
					}
				} else {
					var result dns.SRVResult
					result, err = client.LookupSRV(t.Context(), "_service._tcp.valid.test")
					if len(result.Records) != 0 {
						t.Errorf("malformed server alias/target yielded SRV subset: %+v", result)
					}
				}
				if !errors.Is(err, dns.ErrMalformed) {
					t.Errorf("invalid name originated in DNS response: want ErrMalformed, got %v", err)
				}
				if errors.Is(err, dns.ErrInvalidOptions) {
					t.Errorf("valid caller input misclassified as ErrInvalidOptions for server target %q: %v", target, err)
				}
				requireNoAbsenceSentinel(t, err)
				for len(f.requests) > 0 {
					request := nextRequest(t, f)
					if request.Message.Questions[0].Name.String() == target {
						t.Errorf("malformed server name was followed on wire: %+v", request.Message.Questions)
					}
				}
				requireDrained(t, client)
			})
		}
	}
}
