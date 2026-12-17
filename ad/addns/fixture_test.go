package addns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/addns/internal/topology"
	"github.com/otuschhoff/adbind/ad/dns"
)

const (
	d3Domain = "ad.example"
	d3Probe  = "recursive.example"
	d3Wait   = 5 * time.Second
)

func equalSnapshots(a, b Snapshot) bool {
	if a.Closed != b.Closed || a.ActiveOperations != b.ActiveOperations || a.ActiveAttempts != b.ActiveAttempts {
		return false
	}
	x, y := a.Data, b.Data
	if x.Generation != y.Generation || x.Closed != y.Closed || x.ActiveOperations != y.ActiveOperations ||
		x.ActiveAttempts != y.ActiveAttempts || (x.Servers == nil) != (y.Servers == nil) || !slices.Equal(x.Servers, y.Servers) {
		return false
	}
	return equalTopology(a.Topology, b.Topology)
}

func equalTopology(a, b TopologyResult) bool {
	if a.Generation != b.Generation || a.Candidates != b.Candidates || a.Qualified != b.Qualified ||
		a.Unverified != b.Unverified || a.Retired != b.Retired || a.LastProbes != b.LastProbes ||
		a.LastAttempts != b.LastAttempts || a.MembershipComplete != b.MembershipComplete ||
		a.LastAttempt != b.LastAttempt || a.LastSuccess != b.LastSuccess ||
		a.NextRefresh != b.NextRefresh || a.NextRetry != b.NextRetry ||
		(a.Servers == nil) != (b.Servers == nil) || !slices.Equal(a.Servers, b.Servers) {
		return false
	}
	sameError := func(a, b error) bool {
		return errors.Is(a, b) && errors.Is(b, a)
	}
	if !sameError(a.LastError, b.LastError) || (a.Issues == nil) != (b.Issues == nil) {
		return false
	}
	return slices.EqualFunc(a.Issues, b.Issues, func(a, b TopologyIssue) bool {
		return a.Stage == b.Stage && a.Host == b.Host && a.Server == b.Server && sameError(a.Cause, b.Cause)
	})
}

var (
	d3Bootstrap = netip.MustParseAddrPort("192.0.2.200:53")
	d3One       = netip.MustParseAddrPort("192.0.2.1:53")
	d3Two       = netip.MustParseAddrPort("192.0.2.2:53")
	d3Three     = netip.MustParseAddrPort("192.0.2.3:53")
)

type d3Question struct {
	server  netip.AddrPort
	name    string
	kind    dnsmessage.Type
	network string
}

func (q d3Question) control() bool {
	return q.server == d3Bootstrap || q.name == d3Domain && q.kind == dnsmessage.TypeSOA ||
		strings.HasSuffix(q.name, "."+d3Probe)
}

type d3Fixture struct {
	t        *testing.T
	mu       sync.Mutex
	members  []netip.AddrPort
	requests []d3Question
	events   []dns.Event
	hook     func(context.Context, d3Question, *dnsmessage.Message) error
	bad      bool
	ttl      uint32
	ctx      context.Context
	cancel   context.CancelFunc
	conns    map[net.Conn]struct{}
	workers  sync.WaitGroup
	active   atomic.Int32
	peak     atomic.Int32
	dials    atomic.Int32
	now      atomic.Int64
	labels   atomic.Uint64
}

type d3Conn struct {
	net.Conn
	once sync.Once
	f    *d3Fixture
}

func (c *d3Conn) Close() error {
	err := c.Conn.Close()
	// Measure facade-owned connection lifetime, never peer handler lifetime.
	c.once.Do(func() { c.f.active.Add(-1) })
	return err
}

func d3NewFixture(t *testing.T) *d3Fixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	f := &d3Fixture{
		t: t, members: []netip.AddrPort{d3One}, ttl: 3600,
		ctx: ctx, cancel: cancel, conns: make(map[net.Conn]struct{}),
	}
	f.now.Store(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	t.Cleanup(func() {
		cancel()
		f.mu.Lock()
		for conn := range f.conns {
			_ = conn.Close()
		}
		f.mu.Unlock()
		done := make(chan struct{})
		go func() { f.workers.Wait(); close(done) }()
		d3Await(t, done, "private wire fixture drain")
		if active := f.active.Load(); active != 0 {
			t.Errorf("owned connections remain: %d", active)
		}
	})
	return f
}

func (f *d3Fixture) clock() time.Time        { return time.Unix(0, f.now.Load()).UTC() }
func (f *d3Fixture) advance(d time.Duration) { f.now.Add(int64(d)) }
func (f *d3Fixture) setMembers(servers ...netip.AddrPort) {
	f.mu.Lock()
	f.members = append([]netip.AddrPort(nil), servers...)
	f.mu.Unlock()
}

func (f *d3Fixture) setHook(hook func(context.Context, d3Question, *dnsmessage.Message) error) {
	f.mu.Lock()
	f.hook = hook
	f.mu.Unlock()
}

func (f *d3Fixture) trace() []d3Question {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]d3Question(nil), f.requests...)
}

func (f *d3Fixture) count(name string, kind dnsmessage.Type) int {
	n := 0
	for _, q := range f.trace() {
		if q.name == name && q.kind == kind {
			n++
		}
	}
	return n
}

func (f *d3Fixture) options() Options {
	return Options{
		Domain: d3Domain, RecursionProbeZone: d3Probe, QualificationPolicy: QualificationNamespaceAndRecursion,
		Bootstrap: []netip.AddrPort{d3Bootstrap},
		Cadence:   10 * time.Second, MinSpacing: time.Second, MaxStale: time.Minute,
		RefreshTimeout: 3 * time.Second,
		DNS: dns.Options{
			Timeout: 4 * time.Second, AttemptTimeout: time.Second,
			DialContext: f.dial, Observe: func(e dns.Event) {
				f.mu.Lock()
				f.events = append(f.events, e)
				f.mu.Unlock()
			},
		},
	}
}

func d3Client(t *testing.T, f *d3Fixture, mutate func(*Options)) *Client {
	t.Helper()
	o := f.options()
	if mutate != nil {
		mutate(&o)
	}
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := c.topology.Close(context.Background()); closeErr != nil {
		t.Fatal(closeErr)
	}
	// The clock is a private topology test seam, not facade configuration.
	c.topology, err = topology.New(topology.Options{
		Domain: o.Domain, Site: o.Site,
		RecursionProbeZone: o.RecursionProbeZone, Bootstrap: o.Bootstrap, DNS: o.DNS,
		MaxCandidates: o.MaxCandidates, MaxAddressesPerCandidate: o.MaxAddressesPerCandidate,
		ConcurrentProbes: o.ConcurrentProbes, RefreshTimeout: o.RefreshTimeout,
		Cadence: o.Cadence, MinSpacing: o.MinSpacing, MaxStale: o.MaxStale, Budget: c.budget,
		SkipRecursionProbe: o.QualificationPolicy != QualificationNamespaceAndRecursion,
		RequireProbeZone:   o.Diagnostics.Enabled,
		Now:                f.clock, Label: func() (string, error) { return fmt.Sprintf("proof-%d", f.labels.Add(1)), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), d3Wait)
		defer cancel()
		if err := c.Close(ctx); err != nil {
			t.Errorf("facade Close: %v", err)
		}
	})
	return c
}

func d3Await(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(d3Wait):
		t.Fatalf("timeout waiting for %s", what)
	}
}

func d3Eventually(t *testing.T, predicate func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(d3Wait)
	for !predicate() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func d3Name(name string) dnsmessage.Name {
	return dnsmessage.MustNewName(strings.TrimSuffix(name, ".") + ".")
}

func d3RR(name string, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: d3Name(name), Class: dnsmessage.ClassINET, TTL: 3600}, Body: body}
}

func d3SOA(zone string) dnsmessage.Resource {
	return d3RR(zone, &dnsmessage.SOAResource{NS: d3Name("ns." + d3Domain), MBox: d3Name("hostmaster." + d3Domain), MinTTL: 3600})
}

func d3Negative(m *dnsmessage.Message, name string, code dnsmessage.RCode) {
	m.RCode, m.Answers = code, nil
	zone := "example"
	if name == d3Domain || strings.HasSuffix(name, "."+d3Domain) {
		zone = d3Domain
	}
	m.Authorities = []dnsmessage.Resource{d3SOA(zone)}
}

func d3HostName(server netip.AddrPort) string {
	return "ns-" + strings.ReplaceAll(server.Addr().String(), ".", "-") + "." + d3Domain
}

func (f *d3Fixture) response(q d3Question) dnsmessage.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := dnsmessage.Message{Header: dnsmessage.Header{RecursionAvailable: true}}
	if q.control() && f.bad {
		m.RCode = dnsmessage.RCodeServerFailure
		return m
	}
	switch {
	case q.server == d3Bootstrap:
		m.Answers = d3BootstrapAnswers(q, f.members)
	case q.name == d3Domain && q.kind == dnsmessage.TypeSOA:
		m.Authoritative, m.Answers = true, []dnsmessage.Resource{d3SOA(d3Domain)}
	case q.kind == dnsmessage.TypeA:
		m.Answers = []dnsmessage.Resource{d3RR(q.name, &dnsmessage.AResource{A: [4]byte{198, 51, 100, 9}})}
	case q.kind == dnsmessage.TypeSRV:
		m.Answers = []dnsmessage.Resource{d3RR(q.name, &dnsmessage.SRVResource{
			Target: d3Name("target.external.example"), Port: 8443, Priority: 7, Weight: 19,
		})}
	}
	if len(m.Answers) == 0 {
		d3Negative(&m, q.name, dnsmessage.RCodeSuccess)
	}
	for i := range m.Answers {
		m.Answers[i].Header.TTL = f.ttl
	}
	for i := range m.Authorities {
		m.Authorities[i].Header.TTL = f.ttl
	}
	return m
}

func d3BootstrapAnswers(q d3Question, members []netip.AddrPort) []dnsmessage.Resource {
	var answers []dnsmessage.Resource
	for _, endpoint := range members {
		host := d3HostName(endpoint)
		switch {
		case q.name == d3Domain && q.kind == dnsmessage.TypeNS:
			answers = append(answers, d3RR(q.name, &dnsmessage.NSResource{NS: d3Name(host)}))
		case q.name == "_ldap._tcp.dc._msdcs."+d3Domain && q.kind == dnsmessage.TypeSRV:
			answers = append(answers, d3RR(q.name, &dnsmessage.SRVResource{Target: d3Name(host), Port: 389}))
		case q.kind == dnsmessage.TypeA && q.name == host:
			answers = append(answers, d3RR(q.name, &dnsmessage.AResource{A: endpoint.Addr().As4()}))
		}
	}
	return answers
}

func d3ReadPacket(peer io.Reader, network string) ([]byte, error) {
	if network != "tcp" {
		packet := make([]byte, math.MaxUint16)
		n, err := peer.Read(packet)
		return packet[:n], err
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

func (f *d3Fixture) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || network != "udp" && network != "tcp" {
		return nil, fmt.Errorf("fixture requires numeric UDP/TCP: %s %s", network, address)
	}
	client, peer := net.Pipe()
	owned := &d3Conn{Conn: client, f: f}
	active := f.active.Add(1)
	f.dials.Add(1)
	for old := f.peak.Load(); active > old; old = f.peak.Load() {
		if f.peak.CompareAndSwap(old, active) {
			break
		}
	}
	f.mu.Lock()
	f.conns[owned], f.conns[peer] = struct{}{}, struct{}{}
	f.mu.Unlock()
	f.workers.Go(func() {
		defer func() {
			_ = peer.Close()
			f.mu.Lock()
			delete(f.conns, owned)
			delete(f.conns, peer)
			f.mu.Unlock()
		}()
		work, cancel := context.WithCancel(ctx)
		stopFixture := context.AfterFunc(f.ctx, cancel)
		stopPeer := context.AfterFunc(work, func() { _ = peer.Close() })
		defer cancel()
		defer stopFixture()
		defer stopPeer()
		packet, readErr := d3ReadPacket(peer, network)
		if readErr != nil {
			return
		}
		var request dnsmessage.Message
		if unpackErr := request.Unpack(packet); unpackErr != nil {
			f.t.Errorf("unpack: %v", unpackErr)
			return
		}
		if len(request.Questions) != 1 || request.Questions[0].Class != dnsmessage.ClassINET || !request.RecursionDesired {
			f.t.Errorf("expected single recursive IN question: %+v", request)
			return
		}
		q := request.Questions[0]
		question := d3Question{endpoint, strings.TrimSuffix(q.Name.String(), "."), q.Type, network}
		f.mu.Lock()
		f.requests = append(f.requests, question)
		hook := f.hook
		f.mu.Unlock()
		response := f.response(question)
		response.ID, response.Response, response.Questions = request.ID, true, request.Questions
		if hook != nil && hook(work, question, &response) != nil {
			return
		}
		packet, packErr := response.Pack()
		if packErr != nil {
			f.t.Errorf("pack: %v", packErr)
			return
		}
		if network == "tcp" {
			size := len(packet)
			if size > math.MaxUint16 {
				f.t.Errorf("fixture DNS response exceeds TCP frame limit: %d bytes", size)
				return
			}
			frame := make([]byte, size+2)
			binary.BigEndian.PutUint16(frame, uint16(size))
			copy(frame[2:], packet)
			packet = frame
		}
		_, _ = peer.Write(packet)
	})
	return owned, nil
}
