package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

var qualificationServers = []netip.AddrPort{
	netip.MustParseAddrPort("192.0.2.53:53"),
	netip.MustParseAddrPort("192.0.2.54:53"),
}

type fixtureCounts struct {
	Packets, DataPackets, ControlPackets, Dials, ActiveConnections, PeakConnections int
	PeakAttempts, PeakOperations                                                    int
}

type heldReply struct {
	conn    *net.UDPConn
	peer    netip.AddrPort
	message dnsmessage.Message
}

type qualificationFixture struct {
	ctx       context.Context
	cancel    context.CancelFunc
	conns     []*net.UDPConn
	done      chan error
	mu        sync.Mutex
	members   []int
	recursive [3]bool
	counts    fixtureCounts
	sequence  byte
	gate      chan struct{}
	signaled  bool
	ready     chan struct{}
	readySent bool
	held      []heldReply
	received  chan struct{}
}

func newQualificationFixture(ctx context.Context) (*qualificationFixture, error) {
	work, cancel := context.WithCancel(ctx)
	fixture := &qualificationFixture{
		ctx: work, cancel: cancel, done: make(chan error, 3),
		members: []int{1}, recursive: [3]bool{true, true, true}, received: make(chan struct{}, 3),
	}
	for range 3 {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			cancel()
			var cleanup []error
			for _, opened := range fixture.conns {
				cleanup = append(cleanup, opened.Close())
			}
			return nil, errors.Join(append([]error{err}, cleanup...)...)
		}
		fixture.conns = append(fixture.conns, conn)
	}
	for index, conn := range fixture.conns {
		go func() { fixture.done <- fixture.serve(index, conn) }()
	}
	return fixture, nil
}

func (fixture *qualificationFixture) close() error {
	fixture.cancel()
	var failures []error
	for _, conn := range fixture.conns {
		failures = append(failures, conn.Close())
	}
	for range fixture.conns {
		if err := <-fixture.done; !errors.Is(err, net.ErrClosed) {
			failures = append(failures, err)
		}
	}
	if fixture.snapshot().ActiveConnections != 0 {
		failures = append(failures, errors.New("qualification leaked client connections"))
	}
	return errors.Join(failures...)
}

func (fixture *qualificationFixture) bootstrap() netip.AddrPort {
	return fixture.conns[0].LocalAddr().(*net.UDPAddr).AddrPort()
}

func (fixture *qualificationFixture) configure(members []int, secondRecursive bool) {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	fixture.members = append([]int(nil), members...)
	fixture.recursive[2] = secondRecursive
}

func (fixture *qualificationFixture) snapshot() fixtureCounts {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	return fixture.counts
}

func (fixture *qualificationFixture) armGate() {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	fixture.gate, fixture.signaled = make(chan struct{}), false
	fixture.ready, fixture.readySent = make(chan struct{}), false
}

func (fixture *qualificationFixture) usage(attempts, operations int) {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	fixture.counts.PeakAttempts = max(fixture.counts.PeakAttempts, attempts)
	fixture.counts.PeakOperations = max(fixture.counts.PeakOperations, operations)
}

func (fixture *qualificationFixture) resetPeaks() error {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.counts.ActiveConnections != 0 {
		return errors.New("measurement began before preceding wire work drained")
	}
	fixture.counts.PeakConnections, fixture.counts.PeakAttempts, fixture.counts.PeakOperations = 0, 0, 0
	return nil
}

func (fixture *qualificationFixture) observe(event dns.Event) {
	if event.Stage != "attempt" || event.Server != qualificationServers[0] || event.Err == nil {
		return
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.gate != nil && !fixture.signaled {
		close(fixture.gate)
		fixture.signaled = true
	}
}

func (fixture *qualificationFixture) resetHeld() error {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if len(fixture.held) != 0 {
		return errors.New("previous held replies were not released")
	}
	fixture.received = make(chan struct{}, 3)
	return nil
}

func (fixture *qualificationFixture) waitHeld(ctx context.Context, count int) error {
	for range count {
		select {
		case <-fixture.received:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (fixture *qualificationFixture) releaseHeld(send bool) error {
	fixture.mu.Lock()
	held := fixture.held
	fixture.held = nil
	fixture.mu.Unlock()
	if send {
		for _, reply := range held {
			if err := sendQualificationReply(reply.conn, reply.peer, reply.message); err != nil {
				return err
			}
		}
	}
	return nil
}

type qualificationConn struct {
	net.Conn
	once    sync.Once
	fixture *qualificationFixture
}

func (conn *qualificationConn) Close() error {
	err := conn.Conn.Close()
	conn.once.Do(func() {
		conn.fixture.mu.Lock()
		conn.fixture.counts.ActiveConnections--
		conn.fixture.mu.Unlock()
	})
	return err
}

func (fixture *qualificationFixture) dial(ctx context.Context, transport, server string) (net.Conn, error) {
	if transport != "udp" {
		return nil, fmt.Errorf("qualification forbids transport %s", transport)
	}
	index := -1
	if server == fixture.bootstrap().String() {
		index = 0
	}
	for offset, logical := range qualificationServers {
		if server == logical.String() {
			index = offset + 1
		}
	}
	if index < 0 {
		return nil, fmt.Errorf("qualification forbids endpoint %s", server)
	}
	fixture.mu.Lock()
	fixture.counts.Dials++
	fixture.counts.ActiveConnections++
	fixture.counts.PeakConnections = max(fixture.counts.PeakConnections, fixture.counts.ActiveConnections)
	fixture.mu.Unlock()
	conn, err := (&net.Dialer{}).DialContext(ctx, transport, fixture.conns[index].LocalAddr().String())
	if err != nil {
		fixture.mu.Lock()
		fixture.counts.ActiveConnections--
		fixture.mu.Unlock()
		return nil, err
	}
	return &qualificationConn{Conn: conn, fixture: fixture}, nil
}

func qualificationSOA(zone string) dnsmessage.Resource {
	name := dnsmessage.MustNewName(zone)
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.SOAResource{NS: name, MBox: name, MinTTL: 60},
	}
}

func sendQualificationReply(conn *net.UDPConn, peer netip.AddrPort, message dnsmessage.Message) error {
	packet, err := message.Pack()
	if err != nil {
		return err
	}
	_, err = conn.WriteToUDPAddrPort(packet, peer)
	return err
}

func (fixture *qualificationFixture) serve(index int, conn *net.UDPConn) error {
	buffer := make([]byte, 65535)
	for {
		length, peer, err := conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return err
		}
		var request dnsmessage.Message
		if err := request.Unpack(buffer[:length]); err != nil {
			return err
		}
		if request.Response || len(request.Questions) != 1 || request.Questions[0].Class != dnsmessage.ClassINET {
			return errors.New("invalid qualification request shape")
		}
		question := request.Questions[0]
		text := question.Name.String()
		fixture.mu.Lock()
		members := append([]int(nil), fixture.members...)
		recursive, gate, ready := fixture.recursive[index], fixture.gate, fixture.ready
		fixture.counts.Packets++
		control := index == 0 || text == "ad.example." || strings.HasSuffix(text, ".recursion.example.")
		if control {
			fixture.counts.ControlPackets++
		} else {
			fixture.counts.DataPackets++
		}
		fixture.sequence++
		sequence := fixture.sequence
		fixture.mu.Unlock()
		message := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: request.ID, Response: true, RecursionAvailable: recursive},
			Questions: request.Questions,
		}
		header := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 60}
		host := func(member int) dnsmessage.Name {
			return dnsmessage.MustNewName(fmt.Sprintf("dc%d.ad.example.", member))
		}
		switch {
		case index == 0 && text == "ad.example." && question.Type == dnsmessage.TypeNS:
			for _, member := range members {
				message.Answers = append(message.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.NSResource{NS: host(member)}})
			}
		case index == 0 && text == "_ldap._tcp.dc._msdcs.ad.example." && question.Type == dnsmessage.TypeSRV:
			for _, member := range members {
				message.Answers = append(message.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.SRVResource{Target: host(member), Port: 389}})
			}
		case index == 0 && (text == host(1).String() || text == host(2).String()) && question.Type == dnsmessage.TypeA:
			last := byte(53)
			if text == host(2).String() {
				last = 54
			}
			message.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, last}}}}
		case index == 0 && (text == host(1).String() || text == host(2).String()) && question.Type == dnsmessage.TypeAAAA:
			message.Authorities = []dnsmessage.Resource{qualificationSOA("ad.example.")}
		case index != 0 && text == "ad.example." && question.Type == dnsmessage.TypeSOA:
			message.Authoritative = true
			message.Answers = []dnsmessage.Resource{qualificationSOA("ad.example.")}
		case index != 0 && strings.HasSuffix(text, ".recursion.example.") && question.Type == dnsmessage.TypeA:
			message.RCode = dnsmessage.RCodeNameError
			message.Authorities = []dnsmessage.Resource{qualificationSOA("recursion.example.")}
		case index != 0 && question.Type == dnsmessage.TypeA:
			switch text {
			case "cold.example.", "warm.example.", "reload.example.", "filtered.example.", "absent.example.",
				"race.example.", "failover.example.", "blocked-positive.example.", "blocked-negative.example.",
				"hold-0.example.", "hold-1.example.", "hold-2.example.":
			default:
				return fmt.Errorf("unexpected qualification data name %s", text)
			}
			if text == "absent.example." || text == "blocked-negative.example." || text == "race.example." && index == 1 {
				message.RCode = dnsmessage.RCodeNameError
				message.Authorities = []dnsmessage.Resource{qualificationSOA("example.")}
			} else if text == "failover.example." && index == 1 {
				message.RCode = dnsmessage.RCodeServerFailure
			} else {
				message.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{198, 51, 100, sequence}}}}
				if text == "race.example." {
					message.Answers = append(message.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, sequence}}})
				}
			}
			if index == 2 && (text == "race.example." || text == "failover.example.") {
				if gate == nil || ready == nil {
					return errors.New("racing fixture was not armed")
				}
				fixture.mu.Lock()
				if !fixture.readySent {
					close(ready)
					fixture.readySent = true
				}
				fixture.mu.Unlock()
				select {
				case <-gate:
				case <-fixture.ctx.Done():
					return nil
				}
			}
			if index == 1 && (text == "race.example." || text == "failover.example.") {
				if ready == nil {
					return errors.New("racing fixture readiness was not armed")
				}
				select {
				case <-ready:
				case <-fixture.ctx.Done():
					return nil
				}
			}
			if strings.HasPrefix(text, "blocked-") || strings.HasPrefix(text, "hold-") {
				fixture.mu.Lock()
				if len(fixture.held) == 3 {
					fixture.mu.Unlock()
					return errors.New("held reply bound exceeded")
				}
				fixture.held = append(fixture.held, heldReply{conn, peer, message})
				received := fixture.received
				fixture.mu.Unlock()
				received <- struct{}{}
				continue
			}
		default:
			return fmt.Errorf("unexpected qualification question endpoint=%d name=%s type=%d", index, text, question.Type)
		}
		if err := sendQualificationReply(conn, peer, message); err != nil {
			return err
		}
	}
}
