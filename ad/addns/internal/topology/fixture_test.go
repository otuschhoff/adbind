package topology

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

const (
	testDomain    = "ad.example"
	testProbeZone = "recursion.example"
)

var testBootstrap = netip.MustParseAddrPort("192.0.2.200:53")

type testQuestion struct {
	server netip.AddrPort
	name   string
	kind   dnsmessage.Type
}

type testWorld struct {
	t         *testing.T
	mu        sync.Mutex
	ns, dc    []string
	siteDC    []string
	addresses map[string][]netip.Addr
	bad       map[string]dnsmessage.RCode
	proof     map[netip.AddrPort]string
	ttl       uint32
	requests  []testQuestion
	active    atomic.Int32
	peak      atomic.Int32
	now       atomic.Int64
	labels    atomic.Uint64
	hook      func(context.Context, testQuestion) error
	workers   sync.WaitGroup
}

type testCountedConn struct {
	net.Conn
	once   sync.Once
	active *atomic.Int32
}

func (c *testCountedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.active.Add(-1) })
	return err
}

func newTestWorld(t *testing.T) *testWorld {
	t.Helper()
	w := &testWorld{
		t:  t,
		ns: []string{"ns.ad.example"}, addresses: map[string][]netip.Addr{
			"ns.ad.example": {netip.MustParseAddr("192.0.2.1")},
		},
		bad: make(map[string]dnsmessage.RCode), proof: make(map[netip.AddrPort]string), ttl: 3600,
	}
	w.now.Store(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	t.Cleanup(func() {
		done := make(chan struct{})
		go func() { w.workers.Wait(); close(done) }()
		testWait(t, done, "fixture workers")
	})
	return w
}

func (w *testWorld) clock() time.Time        { return time.Unix(0, w.now.Load()).UTC() }
func (w *testWorld) advance(d time.Duration) { w.now.Add(int64(d)) }
func (w *testWorld) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.requests)
}

func (w *testWorld) options() Options {
	return Options{
		Domain: testDomain, RecursionProbeZone: testProbeZone,
		Bootstrap: []netip.AddrPort{testBootstrap},
		Cadence:   10 * time.Second, MinSpacing: time.Second, MaxStale: time.Minute,
		RefreshTimeout: 3 * time.Second, Now: w.clock,
		Label: func() (string, error) { return fmt.Sprintf("proof-%d", w.labels.Add(1)), nil },
		DNS:   dns.Options{Timeout: 4 * time.Second, AttemptTimeout: time.Second, DialContext: w.dial},
	}
}

func testOwner(t *testing.T, w *testWorld, change func(*Options)) *Owner {
	t.Helper()
	options := w.options()
	if change != nil {
		change(&options)
	}
	owner, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := owner.Close(ctx); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return owner
}

func testWait(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for %s", what)
	}
}

func testEventually(t *testing.T, predicate func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !predicate() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func (w *testWorld) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || (network != "udp" && network != "tcp") {
		return nil, fmt.Errorf("fixture requires numeric UDP/TCP endpoint: %s %s", network, address)
	}
	client, peer := net.Pipe()
	active := w.active.Add(1)
	for old := w.peak.Load(); active > old; old = w.peak.Load() {
		if w.peak.CompareAndSwap(old, active) {
			break
		}
	}
	w.workers.Go(func() {
		defer func() { _ = peer.Close() }()
		stop := context.AfterFunc(ctx, func() { _ = peer.Close() })
		defer stop()
		packet, readErr := testReadPacket(peer, network)
		if readErr != nil {
			return
		}
		var request dnsmessage.Message
		if request.Unpack(packet) != nil || len(request.Questions) != 1 {
			return
		}
		q := request.Questions[0]
		question := testQuestion{endpoint, normalize(q.Name.String()), q.Type}
		w.mu.Lock()
		w.requests = append(w.requests, question)
		hook := w.hook
		w.mu.Unlock()
		if hook != nil && hook(ctx, question) != nil {
			return
		}
		response := w.respond(question)
		response.ID, response.Response = request.ID, true
		response.Questions = request.Questions
		packet, packErr := response.Pack()
		if packErr != nil {
			return
		}
		if network == "tcp" {
			size := len(packet)
			if size > math.MaxUint16 {
				w.t.Errorf("fixture DNS response exceeds TCP frame limit: %d bytes", size)
				return
			}
			frame := make([]byte, 2+size)
			binary.BigEndian.PutUint16(frame, uint16(size))
			copy(frame[2:], packet)
			packet = frame
		}
		_, _ = peer.Write(packet)
	})
	return &testCountedConn{Conn: client, active: &w.active}, nil
}

func testReadPacket(peer io.Reader, network string) ([]byte, error) {
	if network != "tcp" {
		packet := make([]byte, math.MaxUint16)
		n, err := peer.Read(packet)
		if err != nil {
			return nil, fmt.Errorf("read fixture dns datagram: %w", err)
		}
		return packet[:n], nil
	}
	var prefix [2]byte
	if _, err := io.ReadFull(peer, prefix[:]); err != nil {
		return nil, fmt.Errorf("read fixture dns length: %w", err)
	}
	packet := make([]byte, binary.BigEndian.Uint16(prefix[:]))
	if _, err := io.ReadFull(peer, packet); err != nil {
		return nil, fmt.Errorf("read fixture dns payload: %w", err)
	}
	return packet, nil
}

func testName(value string) dnsmessage.Name {
	return dnsmessage.MustNewName(strings.TrimSuffix(value, ".") + ".")
}

func testRR(name string, ttl uint32, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{
		Name: testName(name), Class: dnsmessage.ClassINET, TTL: ttl,
	}, Body: body}
}

func testSOA(zone string, ttl uint32) dnsmessage.Resource {
	return testRR(zone, ttl, &dnsmessage.SOAResource{
		NS: testName("ns." + testDomain), MBox: testName("hostmaster." + testDomain), MinTTL: ttl,
	})
}

func (w *testWorld) respond(q testQuestion) dnsmessage.Message {
	w.mu.Lock()
	defer w.mu.Unlock()
	response := dnsmessage.Message{Header: dnsmessage.Header{RecursionAvailable: true}}
	if code, bad := w.bad[q.name]; bad {
		response.RCode = code
		return response
	}
	if q.server != testBootstrap {
		return w.respondToProbe(q, response)
	}
	return w.respondToBootstrap(q, response)
}

func (w *testWorld) respondToProbe(q testQuestion, response dnsmessage.Message) dnsmessage.Message {
	mode := w.proof[q.server]
	if q.kind == dnsmessage.TypeSOA && q.name == testDomain {
		return w.respondToNamespaceProbe(mode, response)
	}
	if strings.HasSuffix(q.name, "."+testProbeZone) && q.kind == dnsmessage.TypeA {
		switch mode {
		case "positive":
			response.Answers = []dnsmessage.Resource{testRR(q.name, w.ttl, &dnsmessage.AResource{A: [4]byte{198, 51, 100, 7}})}
		case "unusable", "multicast":
			value := [4]byte{}
			if mode == "multicast" {
				value = [4]byte{224, 0, 0, 1}
			}
			response.Answers = []dnsmessage.Resource{testRR(q.name, w.ttl, &dnsmessage.AResource{A: value})}
			response.Authorities = []dnsmessage.Resource{testSOA(testProbeZone, w.ttl)}
		case "coowner":
			response.Answers = []dnsmessage.Resource{
				testRR(q.name, w.ttl, &dnsmessage.CNAMEResource{CNAME: testName("target." + testProbeZone)}),
				testRR(q.name, w.ttl, &dnsmessage.AResource{A: [4]byte{198, 51, 100, 7}}),
			}
		case "nxdomain-positive":
			response.RCode = dnsmessage.RCodeNameError
			response.Answers = []dnsmessage.Resource{testRR(q.name, w.ttl, &dnsmessage.AResource{A: [4]byte{198, 51, 100, 7}})}
			response.Authorities = []dnsmessage.Resource{testSOA(testProbeZone, w.ttl)}
		case "aa":
			response.Authoritative = true
			response.Authorities = []dnsmessage.Resource{testSOA(testProbeZone, w.ttl)}
		case "no-ra":
			response.RecursionAvailable = false
			response.Authorities = []dnsmessage.Resource{testSOA(testProbeZone, w.ttl)}
		case "irrelevant":
			response.Authorities = []dnsmessage.Resource{testSOA("unrelated.example", w.ttl)}
		case "bare":
		case "alias":
			response.Answers = []dnsmessage.Resource{testRR(q.name, w.ttl, &dnsmessage.CNAMEResource{CNAME: testName("target." + testProbeZone)})}
		case "servfail":
			response.RCode = dnsmessage.RCodeServerFailure
		case "nxdomain":
			response.RCode = dnsmessage.RCodeNameError
			response.Authorities = []dnsmessage.Resource{testSOA(testProbeZone, w.ttl)}
		default:
			response.Authorities = []dnsmessage.Resource{testSOA(testProbeZone, w.ttl)}
		}
		return response
	}
	response.RCode = dnsmessage.RCodeRefused
	return response
}

func (w *testWorld) respondToNamespaceProbe(mode string, response dnsmessage.Message) dnsmessage.Message {
	if mode == "non-dns" {
		response.RCode = dnsmessage.RCodeRefused
		return response
	}
	response.Authoritative = true
	response.Answers = []dnsmessage.Resource{testSOA(testDomain, w.ttl)}
	switch mode {
	case "namespace-missing":
		response.Answers = nil
	case "namespace-irrelevant":
		response.Answers = []dnsmessage.Resource{testSOA("other.example.test", w.ttl)}
	case "namespace-wrong-class":
		response.Answers[0].Header.Class = dnsmessage.ClassCHAOS
	case "namespace-coowner", "namespace-coowner-first":
		alias := testRR(testDomain, w.ttl, &dnsmessage.CNAMEResource{CNAME: testName("alias." + testDomain)})
		if mode == "namespace-coowner-first" {
			response.Answers = append([]dnsmessage.Resource{alias}, response.Answers...)
		} else {
			response.Answers = append(response.Answers, alias)
		}
	}
	return response
}

func (w *testWorld) respondToBootstrap(q testQuestion, response dnsmessage.Message) dnsmessage.Message {
	negative := func(zone string) dnsmessage.Message {
		response.Authorities = []dnsmessage.Resource{testSOA(zone, w.ttl)}
		return response
	}
	if q.name == testDomain && q.kind == dnsmessage.TypeNS {
		for _, host := range w.ns {
			response.Answers = append(response.Answers, testRR(testDomain, w.ttl, &dnsmessage.NSResource{NS: testName(host)}))
			response.Additionals = append(response.Additionals, testRR(host, w.ttl, &dnsmessage.AResource{A: [4]byte{203, 0, 113, 99}}))
		}
		if len(w.ns) == 0 {
			return negative(testDomain)
		}
		return response
	}
	if strings.HasPrefix(q.name, "_ldap._tcp.") && q.kind == dnsmessage.TypeSRV {
		hosts := w.dc
		if strings.Contains(q.name, "._sites.") {
			hosts = w.siteDC
		}
		for _, host := range hosts {
			response.Answers = append(response.Answers, testRR(q.name, w.ttl, &dnsmessage.SRVResource{Port: 389, Target: testName(host)}))
		}
		if len(hosts) == 0 {
			return negative(testDomain)
		}
		return response
	}
	if q.kind == dnsmessage.TypeA || q.kind == dnsmessage.TypeAAAA {
		for _, address := range w.addresses[q.name] {
			if address.Is4() && q.kind == dnsmessage.TypeA {
				response.Answers = append(response.Answers, testRR(q.name, w.ttl, &dnsmessage.AResource{A: address.As4()}))
			}
			if address.Is6() && q.kind == dnsmessage.TypeAAAA {
				response.Answers = append(response.Answers, testRR(q.name, w.ttl, &dnsmessage.AAAAResource{AAAA: address.As16()}))
			}
		}
		if len(response.Answers) == 0 {
			labels := strings.Split(q.name, ".")
			return negative(strings.Join(labels[len(labels)-2:], "."))
		}
		return response
	}
	return negative(testDomain)
}

func testEnsure(t *testing.T, owner *Owner) Plan {
	t.Helper()
	plan, err := owner.Ensure(context.Background())
	if err != nil || len(plan.Servers) == 0 {
		t.Fatalf("Ensure: servers=%v err=%v snapshot=%+v", plan.Servers, err, owner.Snapshot())
	}
	return plan
}
