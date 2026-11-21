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

func qualificationServers() []netip.AddrPort {
	return []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.53:53"),
		netip.MustParseAddrPort("192.0.2.54:53"),
	}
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
	ctx           context.Context
	cancel        context.CancelFunc
	conns         []*net.UDPConn
	bootstrapAddr netip.AddrPort
	done          chan error
	mu            sync.Mutex
	members       []int
	recursive     [3]bool
	counts        fixtureCounts
	sequence      byte
	gate          chan struct{}
	signaled      bool
	ready         chan struct{}
	readySent     bool
	held          []heldReply
	received      chan struct{}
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
			return nil, errors.Join(append([]error{err}, fixture.closeListeners()...)...)
		}
		fixture.conns = append(fixture.conns, conn)
	}
	bootstrap, ok := fixture.conns[0].LocalAddr().(*net.UDPAddr)
	if !ok {
		cancel()
		return nil, errors.Join(append(
			[]error{errors.New("qualification bootstrap did not bind a UDP address")}, fixture.closeListeners()...,
		)...)
	}
	fixture.bootstrapAddr = bootstrap.AddrPort()
	for index, conn := range fixture.conns {
		go func() { fixture.done <- fixture.serve(index, conn) }()
	}
	return fixture, nil
}

func (fixture *qualificationFixture) close() error {
	fixture.cancel()
	failures := fixture.closeListeners()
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

func (fixture *qualificationFixture) closeListeners() []error {
	failures := make([]error, 0, len(fixture.conns))
	for _, conn := range fixture.conns {
		failures = append(failures, conn.Close())
	}
	return failures
}

func (fixture *qualificationFixture) bootstrap() netip.AddrPort {
	return fixture.bootstrapAddr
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
	if event.Stage != "attempt" || event.Server != qualificationServers()[0] || event.Err == nil {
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
			return ctx.Err() //nolint:wrapcheck // Preserve the caller's cancellation result.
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
	return err //nolint:wrapcheck // The wrapper counts closes but does not change the connection contract.
}

func (fixture *qualificationFixture) dial(ctx context.Context, transport, server string) (net.Conn, error) {
	if transport != "udp" {
		return nil, fmt.Errorf("qualification forbids transport %s", transport)
	}
	index := -1
	if server == fixture.bootstrap().String() {
		index = 0
	}
	for offset, logical := range qualificationServers() {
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
		return nil, err //nolint:wrapcheck // The injected dialer preserves socket and cancellation errors.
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
		return err //nolint:wrapcheck // Surface the original fixture encoding error.
	}
	_, err = conn.WriteToUDPAddrPort(packet, peer)
	return err //nolint:wrapcheck // Surface the original UDP write error.
}

func (fixture *qualificationFixture) serve(index int, conn *net.UDPConn) error {
	buffer := make([]byte, 65535)
	for {
		length, peer, err := conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return err //nolint:wrapcheck // Preserve the listener error for fixture shutdown.
		}
		var request dnsmessage.Message
		if decodeErr := request.Unpack(buffer[:length]); decodeErr != nil {
			return decodeErr //nolint:wrapcheck // Surface the original fixture decoding error.
		}
		if request.Response || len(request.Questions) != 1 || request.Questions[0].Class != dnsmessage.ClassINET {
			return errors.New("invalid qualification request shape")
		}
		stop, replyErr := fixture.respond(index, conn, peer, request)
		if stop || replyErr != nil {
			return replyErr
		}
	}
}

type replyState struct {
	members   []int
	recursive bool
	gate      <-chan struct{}
	ready     chan struct{}
	sequence  byte
}

func (fixture *qualificationFixture) recordRequest(index int, text string) replyState {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	fixture.counts.Packets++
	if index == 0 || text == "ad.example." || strings.HasSuffix(text, ".recursion.example.") {
		fixture.counts.ControlPackets++
	} else {
		fixture.counts.DataPackets++
	}
	fixture.sequence++
	return replyState{
		members: append([]int(nil), fixture.members...), recursive: fixture.recursive[index],
		gate: fixture.gate, ready: fixture.ready, sequence: fixture.sequence,
	}
}

func (fixture *qualificationFixture) respond(index int, conn *net.UDPConn, peer netip.AddrPort, request dnsmessage.Message) (bool, error) {
	question := request.Questions[0]
	name := question.Name.String()
	state := fixture.recordRequest(index, name)
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: request.ID, Response: true, RecursionAvailable: state.recursive},
		Questions: request.Questions,
	}
	header := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 60}
	if index == 0 && fillBootstrapReply(&message, header, name, state.members) {
		return false, sendQualificationReply(conn, peer, message)
	}
	switch {
	case index != 0 && name == "ad.example." && question.Type == dnsmessage.TypeSOA:
		message.Authoritative = true
		message.Answers = []dnsmessage.Resource{qualificationSOA("ad.example.")}
	case index != 0 && strings.HasSuffix(name, ".recursion.example.") && question.Type == dnsmessage.TypeA:
		message.RCode = dnsmessage.RCodeNameError
		message.Authorities = []dnsmessage.Resource{qualificationSOA("recursion.example.")}
	case index != 0 && question.Type == dnsmessage.TypeA:
		return fixture.respondData(index, name, header, state, heldReply{conn: conn, peer: peer, message: message})
	default:
		return false, fmt.Errorf("unexpected qualification question endpoint=%d name=%s type=%d", index, name, question.Type)
	}
	return false, sendQualificationReply(conn, peer, message)
}

func fillBootstrapReply(message *dnsmessage.Message, header dnsmessage.ResourceHeader, name string, members []int) bool {
	host := func(member int) dnsmessage.Name {
		return dnsmessage.MustNewName(fmt.Sprintf("dc%d.ad.example.", member))
	}
	switch {
	case name == "ad.example." && header.Type == dnsmessage.TypeNS:
		for _, member := range members {
			message.Answers = append(message.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.NSResource{NS: host(member)}})
		}
	case name == "_ldap._tcp.dc._msdcs.ad.example." && header.Type == dnsmessage.TypeSRV:
		for _, member := range members {
			message.Answers = append(message.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.SRVResource{Target: host(member), Port: 389}})
		}
	case name == "dc1.ad.example." || name == "dc2.ad.example.":
		return fillBootstrapAddress(message, header, name)
	default:
		return false
	}
	return true
}

func fillBootstrapAddress(message *dnsmessage.Message, header dnsmessage.ResourceHeader, name string) bool {
	if header.Type == dnsmessage.TypeA {
		last := byte(53)
		if name == "dc2.ad.example." {
			last = 54
		}
		message.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, last}}}}
		return true
	}
	if header.Type == dnsmessage.TypeAAAA {
		message.Authorities = []dnsmessage.Resource{qualificationSOA("ad.example.")}
		return true
	}
	return false
}

func (fixture *qualificationFixture) respondData(
	index int, name string, header dnsmessage.ResourceHeader, state replyState, reply heldReply,
) (bool, error) {
	if err := fillDataReply(&reply.message, header, name, index, state.sequence); err != nil {
		return false, err
	}
	if name == "race.example." || name == "failover.example." {
		if stop, err := fixture.waitForRace(index, state); stop || err != nil {
			return stop, err
		}
	}
	if strings.HasPrefix(name, "blocked-") || strings.HasPrefix(name, "hold-") {
		return false, fixture.holdReply(reply)
	}
	return false, sendQualificationReply(reply.conn, reply.peer, reply.message)
}

func fillDataReply(message *dnsmessage.Message, header dnsmessage.ResourceHeader, name string, index int, sequence byte) error {
	switch name {
	case "cold.example.", "warm.example.", "reload.example.", "filtered.example.", "absent.example.",
		"race.example.", "failover.example.", "blocked-positive.example.", "blocked-negative.example.",
		"hold-0.example.", "hold-1.example.", "hold-2.example.":
	default:
		return fmt.Errorf("unexpected qualification data name %s", name)
	}
	switch {
	case name == "absent.example." || name == "blocked-negative.example." || name == "race.example." && index == 1:
		message.RCode = dnsmessage.RCodeNameError
		message.Authorities = []dnsmessage.Resource{qualificationSOA("example.")}
	case name == "failover.example." && index == 1:
		message.RCode = dnsmessage.RCodeServerFailure
	default:
		message.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{198, 51, 100, sequence}}}}
		if name == "race.example." {
			message.Answers = append(message.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, sequence}}})
		}
	}
	return nil
}

func (fixture *qualificationFixture) waitForRace(index int, state replyState) (bool, error) {
	wait := (<-chan struct{})(state.ready)
	if index == 2 {
		if state.gate == nil || state.ready == nil {
			return false, errors.New("racing fixture was not armed")
		}
		fixture.mu.Lock()
		if !fixture.readySent {
			close(state.ready)
			fixture.readySent = true
		}
		fixture.mu.Unlock()
		wait = state.gate
	} else if state.ready == nil {
		return false, errors.New("racing fixture readiness was not armed")
	}
	select {
	case <-wait:
		return false, nil
	case <-fixture.ctx.Done():
		return true, nil
	}
}

func (fixture *qualificationFixture) holdReply(reply heldReply) error {
	fixture.mu.Lock()
	if len(fixture.held) == 3 {
		fixture.mu.Unlock()
		return errors.New("held reply bound exceeded")
	}
	fixture.held = append(fixture.held, reply)
	received := fixture.received
	fixture.mu.Unlock()
	received <- struct{}{}
	return nil
}
