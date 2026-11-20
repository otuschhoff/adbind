// Package dnswire contains cache-free DNS transport shared by query owners and
// the legacy cache wrapper. It has no host configuration or import-time work.
package dnswire

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	connutil "github.com/otuschhoff/adbind/ad/internal/conn"
	"github.com/otuschhoff/adbind/ad/observe"
)

var (
	ErrCapacity  = errors.New("DNS capacity exceeded")
	ErrMalformed = errors.New("malformed DNS response")
)

type Dial func(context.Context, string, string) (net.Conn, error)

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

func NewBudget(limit int) *Budget { return &Budget{slots: make(chan struct{}, limit)} }

// NewSharedBudget reserves one attempt for bounded control work when capacity
// permits it. A one-slot owner necessarily serializes both classes.
func NewSharedBudget(limit int) *Budget {
	budget := NewBudget(limit)
	if limit > 1 {
		budget.data = make(chan struct{}, limit-1)
	}
	return budget
}

func (budget *Budget) Active() int { return len(budget.slots) }

func (budget *Budget) Capacity() int { return cap(budget.slots) }

func (budget *Budget) Acquire(ctx context.Context) (func(), error) {
	control, ok := ctx.Value(controlKey{}).(control)
	reserved := budget.data != nil && (!ok || control.budget != budget || !control.reserved)
	if reserved {
		select {
		case budget.data <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	releaseData := func() {
		if reserved {
			<-budget.data
		}
	}
	select {
	case budget.slots <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-budget.slots
			releaseData()
			return nil, err
		}
		return func() { <-budget.slots; releaseData() }, nil
	case <-ctx.Done():
		releaseData()
		return nil, ctx.Err()
	}
}

func ContextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func writePacket(conn net.Conn, packet []byte, legacy bool) error {
	if legacy {
		n, err := conn.Write(packet)
		if err != nil {
			return err
		}
		if n != len(packet) {
			return io.ErrShortWrite
		}
		return nil
	}
	for len(packet) > 0 {
		n, err := conn.Write(packet)
		if err != nil {
			return err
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
func Exchange(ctx context.Context, server string, question dnsmessage.Question, dial Dial, limits Limits) (result *dnsmessage.Message, err error) {
	result, _, err = ExchangeWithPeer(ctx, server, question, dial, limits)
	return result, err
}

func ExchangeWithPeer(ctx context.Context, server string, question dnsmessage.Question, dial Dial, limits Limits) (*dnsmessage.Message, connutil.Peer, error) {
	if dial == nil {
		dial = (&net.Dialer{Timeout: 2 * time.Second}).DialContext
	}
	var peer connutil.Peer
	result, err := exchange(ctx, server, question, dial, limits, &peer)
	return result, peer, err
}

func exchange(ctx context.Context, server string, question dnsmessage.Question, dial Dial, limits Limits, peer *connutil.Peer) (result *dnsmessage.Message, err error) {
	finish := func(string, bool, error) {}
	responded := false
	defer func() { finish(peer.Address, responded, err) }()
	legacy := limits.MessageBytes == 0 && limits.Records == 0
	if !legacy {
		defer func() {
			cause := ContextError(ctx)
			if cause != nil {
				result, err = nil, errors.Join(cause, err)
			}
		}()
	}
	malformed := func(text string) error {
		if legacy {
			return &net.DNSError{Err: text, IsTemporary: true}
		}
		return errors.Join(ErrMalformed, errors.New(text))
	}
	parseError := func(err error) error {
		if legacy {
			return err
		}
		return errors.Join(ErrMalformed, err)
	}
	var random [2]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	request := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(random[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{question}}
	packet, err := request.Pack()
	if err != nil {
		return nil, err
	}
	maxBytes := limits.MessageBytes
	if maxBytes == 0 {
		maxBytes = 65535
	}
	for _, transport := range []string{"udp", "tcp"} {
		if dial == nil {
			dial = (&net.Dialer{Timeout: 2 * time.Second}).DialContext
		}
		noteAttempt(ctx, server)
		hooks, _ := ctx.Value(hooksKey{}).(observe.Hooks)
		attempt, completed := hooks.StartAttempt(ctx, observe.ExchangeTrace,
			observe.ExchangeEvent{Protocol: "dns", Request: question.Type.String(), Server: server, Transport: transport})
		finish, responded, *peer = completed, false, connutil.Peer{}
		conn, err := connutil.CapturePeer(dial, peer)(attempt, transport, server)
		if err != nil {
			return nil, err
		}
		stop := connutil.CloseOnCancel(ctx, conn)
		deadline, _ := ctx.Deadline()
		if err := conn.SetDeadline(deadline); err != nil {
			_ = conn.Close()
			stop()
			return nil, err
		}
		response, err := func() ([]byte, error) {
			defer func() { _ = conn.Close() }()
			if transport == "tcp" {
				frame := make([]byte, 2+len(packet))
				binary.BigEndian.PutUint16(frame, uint16(len(packet)))
				copy(frame[2:], packet)
				if err := writePacket(conn, frame, legacy); err != nil {
					return nil, err
				}
				var length [2]byte
				if _, err := io.ReadFull(conn, length[:]); err != nil {
					return nil, err
				}
				size := int(binary.BigEndian.Uint16(length[:]))
				if size > maxBytes {
					return nil, ErrCapacity
				}
				body := make([]byte, size)
				_, err := io.ReadFull(conn, body)
				return body, err
			}
			if err := writePacket(conn, packet, legacy); err != nil {
				return nil, err
			}
			body := make([]byte, min(65535, maxBytes+1))
			length, err := conn.Read(body)
			if length > maxBytes {
				return nil, ErrCapacity
			}
			return body[:length], err
		}()
		stop()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, err
		}
		if !legacy && len(response) < 12 {
			return nil, errors.Join(ErrMalformed, io.ErrUnexpectedEOF)
		}
		if !legacy && binary.BigEndian.Uint16(response[4:6]) != 1 {
			return nil, malformed("invalid DNS questions")
		}
		if !legacy && limits.Records > 0 {
			count := int(binary.BigEndian.Uint16(response[6:8])) + int(binary.BigEndian.Uint16(response[8:10])) + int(binary.BigEndian.Uint16(response[10:12]))
			if count > limits.Records {
				return nil, ErrCapacity
			}
		}
		if transport == "udp" {
			var parser dnsmessage.Parser
			header, err := parser.Start(response)
			if err != nil {
				return nil, parseError(err)
			}
			if header.Truncated {
				actual, err := parser.Question()
				if err != nil || !header.Response || header.ID != request.ID || header.OpCode != 0 ||
					actual.Type != question.Type || actual.Class != question.Class || !strings.EqualFold(actual.Name.String(), question.Name.String()) {
					return nil, malformed("mismatched truncated DNS response")
				}
				if _, err := parser.Question(); err != dnsmessage.ErrSectionDone {
					return nil, malformed("invalid truncated DNS questions")
				}
				finish(peer.Address, true, nil)
				finish = func(string, bool, error) {}
				continue
			}
		}
		var message dnsmessage.Message
		if err := message.Unpack(response); err != nil {
			return nil, parseError(err)
		}
		if !message.Response || message.ID != request.ID || message.OpCode != 0 || len(message.Questions) != 1 ||
			message.Questions[0].Type != question.Type || message.Questions[0].Class != question.Class ||
			!strings.EqualFold(message.Questions[0].Name.String(), question.Name.String()) {
			return nil, malformed("mismatched DNS response")
		}
		if message.Truncated {
			return nil, malformed("truncated TCP DNS response")
		}
		responded = true
		noteTTL(ctx, &message)
		return &message, nil
	}
	return nil, malformed("no DNS response")
}
