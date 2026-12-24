// Package dnswire contains cache-free DNS transport shared by query owners and
// the legacy cache wrapper. It has no host configuration or import-time work.
package dnswire

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	connutil "github.com/otuschhoff/adbind/ad/internal/conn"
	"github.com/otuschhoff/adbind/ad/observe"
)

// DefaultPort is the DNS service port used when an endpoint omits its port.
const DefaultPort = "53"

var (
	// ErrCapacity reports that a DNS operation exceeded its configured bounds.
	ErrCapacity = errors.New("DNS capacity exceeded")
	// ErrMalformed classifies invalid responses from bounded exchanges.
	ErrMalformed = errors.New("malformed DNS response")
)

//nolint:gochecknoglobals // Shared 64 KiB UDP receive buffer pool avoids 64 KiB heap allocations per DNS query.
var udpRecvPool = sync.Pool{
	New: func() any {
		buf := make([]byte, math.MaxUint16)
		return &buf
	},
}

// Dial opens an operation-owned DNS transport connection.
type Dial func(context.Context, string, string) (net.Conn, error)

// Limits bounds the response message size and record count.
type Limits struct {
	MessageBytes int
	Records      int
}

// Budget bounds active server attempts, including their UDP/TCP lifetime.
// Owners bound waiting operations separately; canceled acquisition uses no slot.
type Budget struct {
	slots chan struct{}
	data  chan struct{}
}

// NewBudget creates an attempt budget with no reserved control capacity.
func NewBudget(limit int) *Budget {
	limit = max(limit, 0)
	return &Budget{slots: make(chan struct{}, limit)}
}

// NewSharedBudget reserves one attempt for bounded control work when capacity
// permits it. A one-slot owner necessarily serializes both classes.
func NewSharedBudget(limit int) *Budget {
	budget := NewBudget(limit)
	if limit > 1 {
		budget.data = make(chan struct{}, limit-1)
	}
	return budget
}

// Active returns the number of admitted attempts.
func (budget *Budget) Active() int {
	if budget == nil {
		return 0
	}
	return len(budget.slots)
}

// Capacity returns the total number of attempt slots.
func (budget *Budget) Capacity() int {
	if budget == nil {
		return 0
	}
	return cap(budget.slots)
}

// Acquire admits one attempt and returns its release function.
func (budget *Budget) Acquire(ctx context.Context) (func(), error) {
	if budget == nil || cap(budget.slots) == 0 {
		return nil, ErrCapacity
	}
	if ctx == nil {
		return nil, errors.New("dns budget acquire requires context")
	}
	admission, ok := ctx.Value(controlKey{}).(control)
	reserved := budget.data != nil && (!ok || admission.budget != budget || !admission.reserved)
	if reserved {
		select {
		case budget.data <- struct{}{}:
		case <-ctx.Done():
			return nil, operationContextError(ctx)
		}
	}
	releaseData := func() {
		if reserved {
			<-budget.data
		}
	}
	select {
	case budget.slots <- struct{}{}:
		if err := operationContextError(ctx); err != nil {
			<-budget.slots
			releaseData()
			return nil, err
		}
		return func() { <-budget.slots; releaseData() }, nil
	case <-ctx.Done():
		releaseData()
		return nil, operationContextError(ctx)
	}
}

// ContextError reports cancellation or an elapsed deadline, even if the
// context's deadline timer has not fired yet.
func ContextError(ctx context.Context) error {
	if err := operationContextError(ctx); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func operationContextError(ctx context.Context) error {
	if ctx == nil {
		return errors.New("dns operation requires context")
	}
	err := ctx.Err()
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return fmt.Errorf("dns operation context: %w", err)
	}
}

func writePacket(conn net.Conn, packet []byte, legacy bool) error {
	if legacy {
		n, err := conn.Write(packet)
		if err != nil {
			return fmt.Errorf("write dns packet: %w", err)
		}
		if n != len(packet) {
			return io.ErrShortWrite
		}
		return nil
	}
	for len(packet) > 0 {
		n, err := conn.Write(packet)
		if err != nil {
			return fmt.Errorf("write dns packet: %w", err)
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		packet = packet[n:]
	}
	return nil
}

// Exchange sends one question, with TCP fallback but no alias/referral walking.
// Zero limits retain the legacy wire maximum and record policy.
func Exchange(ctx context.Context, server string, question dnsmessage.Question, dial Dial, limits Limits) (*dnsmessage.Message, error) {
	result, _, err := ExchangeWithPeer(ctx, server, question, dial, limits)
	return result, err
}

const (
	defaultDialTimeout     = 2 * time.Second
	defaultExchangeTimeout = 5 * time.Second
	tcpLengthBytes         = 2
	dnsHeaderBytes         = 12
	// maxInlinePacketBytes fits a single-question DNS message (12-byte header +
	// <=255-byte QNAME + 4-byte QTYPE/QCLASS = 271 bytes max) on the stack.
	maxInlinePacketBytes = 280

	dnsQDCountOffset = 4
	dnsANCountOffset = 6
	dnsNSCountOffset = 8
	dnsARCountOffset = 10

	transportUDP = "udp"
	transportTCP = "tcp"
	protocolDNS  = "dns"
)

//nolint:gochecknoglobals // Shared default dialer avoids allocating a net.Dialer per Exchange call when dial == nil.
var defaultDialer = net.Dialer{Timeout: defaultDialTimeout}

// ExchangeWithPeer also returns the peer metadata of the last attempted transport.
//
//nolint:nonamedreturns // Recover dialer or hook panics as errors and report accurate finish status.
func ExchangeWithPeer(ctx context.Context, server string, question dnsmessage.Question, dial Dial, limits Limits) (result *dnsmessage.Message, peer connutil.Peer, err error) {
	if ctx == nil {
		return nil, connutil.Peer{}, errors.New("dns exchange requires context")
	}
	if dial == nil {
		dial = defaultDialer.DialContext
	}
	exchange := wireExchange{
		server: server, question: question, dial: dial, limits: limits,
		legacy: limits == (Limits{}),
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			result = nil
			err = fmt.Errorf("dns exchange panicked: %v", recovered)
		}
		if exchange.finish != nil {
			exchange.finish(exchange.peer.Address, exchange.responded && err == nil, err)
		}
		peer = exchange.peer
	}()
	result, err = exchange.run(ctx)
	if !exchange.legacy {
		if cause := ContextError(ctx); cause != nil {
			result = nil
			if !errors.Is(err, cause) {
				err = errors.Join(cause, err)
			}
		}
	}
	return result, exchange.peer, err
}

type wireExchange struct {
	server    string
	question  dnsmessage.Question
	dial      Dial
	limits    Limits
	legacy    bool
	peer      connutil.Peer
	finish    func(string, bool, error)
	responded bool
}

func (x *wireExchange) checkContext(ctx context.Context) error {
	if x.legacy {
		return operationContextError(ctx)
	}
	return ContextError(ctx)
}

func (x *wireExchange) malformed(text string) error {
	if x.legacy {
		return &net.DNSError{Err: text, IsTemporary: true}
	}
	return errors.Join(ErrMalformed, errors.New(text))
}

func (x *wireExchange) parseError(err error) error {
	if x.legacy {
		return err
	}
	return errors.Join(ErrMalformed, err)
}

// packQuestionFrame reserves a 2-byte TCP length header at frame[:tcpLengthBytes]
// using dnsmessage.NewBuilder's prefix-preserving start offset, avoiding both a
// []dnsmessage.Question heap slice and any second buffer/copy on TCP fallback.
func packQuestionFrame(id uint16, question *dnsmessage.Question, buf *[tcpLengthBytes + maxInlinePacketBytes]byte) ([]byte, error) {
	builder := dnsmessage.NewBuilder(buf[:tcpLengthBytes], dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := builder.StartQuestions(); err != nil {
		return nil, fmt.Errorf("pack dns question: %w", err)
	}
	if err := builder.Question(*question); err != nil {
		return nil, fmt.Errorf("pack dns question: %w", err)
	}
	frame, err := builder.Finish()
	if err != nil {
		return nil, fmt.Errorf("pack dns question: %w", err)
	}
	return frame, nil
}

func (x *wireExchange) run(ctx context.Context) (*dnsmessage.Message, error) {
	if err := x.checkContext(ctx); err != nil {
		return nil, err
	}
	var random [2]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, fmt.Errorf("generate dns transaction id: %w", err)
	}
	id := binary.BigEndian.Uint16(random[:])
	var frameBuf [tcpLengthBytes + maxInlinePacketBytes]byte
	frame, err := packQuestionFrame(id, &x.question, &frameBuf)
	if err != nil {
		return nil, err
	}

	response, err := x.attempt(ctx, transportUDP, frame)
	if err != nil {
		return nil, err
	}
	fallback, err := x.truncatedUDP(response, id)
	if err != nil {
		return nil, err
	}
	if fallback {
		finish := x.finish
		x.finish = nil
		finish(x.peer.Address, true, nil)
		if err = x.checkContext(ctx); err != nil {
			return nil, err
		}
		response, err = x.attempt(ctx, transportTCP, frame)
		if err != nil {
			return nil, err
		}
		if err = x.checkBounds(response); err != nil {
			return nil, err
		}
	}
	message, err := x.unpack(response, id)
	if err != nil {
		return nil, err
	}
	x.responded = true
	noteTTL(ctx, message)
	return message, nil
}

func (x *wireExchange) attempt(ctx context.Context, transport string, frame []byte) ([]byte, error) {
	noteAttempt(ctx, x.server)
	hooks, _ := ctx.Value(hooksKey{}).(observe.Hooks)
	attempt, completed := hooks.StartAttempt(ctx, observe.ExchangeTrace,
		observe.ExchangeEvent{Protocol: protocolDNS, Request: x.question.Type.String(), Server: x.server, Transport: transport})
	x.finish, x.responded, x.peer = completed, false, connutil.Peer{}
	conn, dialErr := connutil.CapturePeer(x.dial, &x.peer)(attempt, transport, x.server)
	if dialErr != nil {
		return nil, dialErr
	}
	if conn == nil {
		return nil, errors.New("dns dial returned no connection")
	}
	defer func() { _ = conn.Close() }() // LIFO: stop() unregisters AfterFunc before conn.Close() runs.
	stop := connutil.CloseOnCancel(attempt, conn)
	defer stop()

	deadline, ok := attempt.Deadline()
	if !ok {
		deadline = time.Now().Add(defaultExchangeTimeout)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set dns connection deadline: %w", err)
	}
	maxBytes := x.limits.MessageBytes
	if maxBytes == 0 {
		maxBytes = math.MaxUint16
	}
	var response []byte
	var err error
	if transport == transportTCP {
		response, err = exchangeTCP(conn, frame, maxBytes, x.legacy)
	} else {
		response, err = exchangeUDP(conn, frame[tcpLengthBytes:], maxBytes, x.legacy)
	}
	if cause := operationContextError(attempt); cause != nil {
		return nil, cause
	}
	return response, err
}

func exchangeTCP(conn net.Conn, frame []byte, maxBytes int, legacy bool) ([]byte, error) {
	packetSize := len(frame) - tcpLengthBytes
	if packetSize <= 0 || packetSize > math.MaxUint16 {
		return nil, ErrCapacity
	}
	binary.BigEndian.PutUint16(frame[:tcpLengthBytes], uint16(packetSize))
	if err := writePacket(conn, frame, legacy); err != nil {
		return nil, err
	}
	var length [tcpLengthBytes]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil, fmt.Errorf("read dns tcp length: %w", err)
	}
	size := int(binary.BigEndian.Uint16(length[:]))
	if size == 0 || (!legacy && size < dnsHeaderBytes) {
		if legacy {
			return nil, fmt.Errorf("read dns tcp response: %w", io.ErrUnexpectedEOF)
		}
		return nil, errors.Join(ErrMalformed, io.ErrUnexpectedEOF)
	}
	if size > maxBytes {
		return nil, ErrCapacity
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, fmt.Errorf("read dns tcp response: %w", err)
	}
	return body, nil
}

func exchangeUDP(conn net.Conn, packet []byte, maxBytes int, legacy bool) ([]byte, error) {
	if err := writePacket(conn, packet, legacy); err != nil {
		return nil, err
	}
	readLimit := min(math.MaxUint16-1, maxBytes) + 1
	bufPtr, ok := udpRecvPool.Get().(*[]byte)
	if !ok || bufPtr == nil || len(*bufPtr) < math.MaxUint16 {
		fresh := make([]byte, math.MaxUint16)
		bufPtr = &fresh
	}
	fullBuf := *bufPtr
	body := fullBuf[:readLimit]
	length := 0
	defer func() {
		if length > 0 {
			clear(fullBuf[:min(length, len(fullBuf))])
		}
		udpRecvPool.Put(bufPtr)
	}()
	var err error
	length, err = conn.Read(body)
	if length > maxBytes {
		return nil, ErrCapacity
	}
	if err != nil {
		return nil, fmt.Errorf("read dns udp response: %w", err)
	}
	if length < 0 {
		return nil, fmt.Errorf("read dns udp response: %w", io.ErrUnexpectedEOF)
	}
	return bytes.Clone(body[:length]), nil
}

func (x *wireExchange) checkBounds(response []byte) error {
	if x.legacy {
		return nil
	}
	if len(response) < dnsHeaderBytes {
		return errors.Join(ErrMalformed, io.ErrUnexpectedEOF)
	}
	if binary.BigEndian.Uint16(response[dnsQDCountOffset:dnsANCountOffset]) != 1 {
		return x.malformed("invalid DNS questions")
	}
	if x.limits.Records > 0 {
		count := int(binary.BigEndian.Uint16(response[dnsANCountOffset:dnsNSCountOffset])) +
			int(binary.BigEndian.Uint16(response[dnsNSCountOffset:dnsARCountOffset])) +
			int(binary.BigEndian.Uint16(response[dnsARCountOffset:dnsHeaderBytes]))
		if count > x.limits.Records {
			return ErrCapacity
		}
	}
	return nil
}

func (x *wireExchange) truncatedUDP(response []byte, id uint16) (bool, error) {
	if err := x.checkBounds(response); err != nil {
		return false, err
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(response)
	if err != nil {
		return false, x.parseError(err)
	}
	if !header.Truncated {
		return false, nil
	}
	actual, err := parser.Question()
	if err != nil || !x.matchesReply(header, id, &actual) {
		return false, x.malformed("mismatched truncated DNS response")
	}
	if _, err := parser.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return false, x.malformed("invalid truncated DNS questions")
	}
	return true, nil
}

func (x *wireExchange) unpack(response []byte, id uint16) (*dnsmessage.Message, error) {
	message := new(dnsmessage.Message)
	if err := message.Unpack(response); err != nil {
		return nil, x.parseError(err)
	}
	if len(message.Questions) != 1 || !x.matchesReply(message.Header, id, &message.Questions[0]) {
		return nil, x.malformed("mismatched DNS response")
	}
	if message.Truncated {
		return nil, x.malformed("truncated TCP DNS response")
	}
	return message, nil
}

func (x *wireExchange) matchesReply(header dnsmessage.Header, id uint16, actual *dnsmessage.Question) bool {
	return header.Response && header.ID == id && header.OpCode == 0 &&
		actual.Type == x.question.Type && actual.Class == x.question.Class &&
		actual.Name.Length == x.question.Name.Length &&
		bytes.EqualFold(actual.Name.Data[:actual.Name.Length], x.question.Name.Data[:x.question.Name.Length])
}
