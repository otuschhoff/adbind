package ldaptransport

import (
	"errors"
	"io"
	"maps"
	"net"
	"sync"
	"sync/atomic"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// MutationTracker is private to one serialized session. Count physical writes
// below TLS/sealing: a protected Write may return zero plaintext bytes even
// after transmitting a complete record and encountering a transport error.
type MutationTracker struct {
	writeMu           sync.Mutex
	mu                sync.Mutex
	sending           atomic.Bool
	sent              atomic.Bool
	request, response ber.Tag
	id                int64
	reply             bool
	code              uint16
	controls          map[string]struct{}
	cause             error
}

func (tracker *MutationTracker) Begin(request, response ber.Tag, controls map[string]struct{}) {
	tracker.writeMu.Lock()
	defer tracker.writeMu.Unlock()
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	tracker.request, tracker.response = request, response
	tracker.controls = maps.Clone(controls)
	tracker.id, tracker.code, tracker.reply = 0, 0, false
	tracker.cause = nil
	tracker.sent.Store(false)
}

func (tracker *MutationTracker) responseNodes(nodes int) int {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if tracker.response != 0 {
		return max(nodes, 8+4*len(tracker.controls))
	}
	return nodes
}

func (tracker *MutationTracker) Finish() (sent, replied bool, code uint16, cause error) {
	tracker.writeMu.Lock()
	defer tracker.writeMu.Unlock()
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	sent, replied, code = tracker.sent.Load(), tracker.reply, tracker.code
	cause = tracker.cause
	tracker.request, tracker.response = 0, 0
	tracker.controls = nil
	return
}

// RecordError retains causes the wire dependency otherwise flattens to strings.
func (tracker *MutationTracker) RecordError(err error) {
	if err == nil {
		return
	}
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if tracker.request != 0 {
		tracker.cause = errors.Join(tracker.cause, err)
	}
}

type mutationPhysicalConn struct {
	net.Conn
	tracker *MutationTracker
}

func (connection *mutationPhysicalConn) Write(body []byte) (int, error) {
	n, err := connection.Conn.Write(body)
	if n > 0 && connection.tracker.sending.Load() {
		connection.tracker.sent.Store(true)
	}
	if n != len(body) && err == nil {
		err = io.ErrShortWrite
	}
	connection.tracker.RecordError(err)
	return n, err
}

func (tracker *MutationTracker) write(connection net.Conn, body []byte) (int, error) {
	tracker.writeMu.Lock()
	defer tracker.writeMu.Unlock()
	tracker.mu.Lock()
	request := tracker.request
	tracker.mu.Unlock()
	if request == 0 {
		return connection.Write(body)
	}
	packet, err := ber.DecodePacketErr(body)
	if err != nil || packet == nil || len(packet.Children) < 2 {
		return 0, ErrProxyProtocol
	}
	if packet.Children[1].Tag == ldap.ApplicationUnbindRequest {
		return connection.Write(body)
	}
	if packet.Children[1].Tag != request {
		return 0, ErrProxyProtocol
	}
	id, ok := packet.Children[0].Value.(int64)
	if !ok || id <= 0 {
		return 0, ErrProxyProtocol
	}
	tracker.mu.Lock()
	if tracker.id != 0 {
		tracker.mu.Unlock()
		return 0, ErrProxyProtocol
	}
	tracker.id = id
	tracker.mu.Unlock()
	tracker.sending.Store(true)
	defer tracker.sending.Store(false)
	n, err := connection.Write(body)
	if n != len(body) && err == nil {
		err = io.ErrShortWrite
	}
	tracker.RecordError(err)
	return n, err
}

func (tracker *MutationTracker) responseShape(frame []byte) (bool, error) {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if tracker.response == 0 {
		return false, nil
	}
	packet, err := ber.DecodePacketErr(frame)
	if err != nil || packet == nil || len(packet.Children) < 2 || len(packet.Children) > 3 {
		return true, ErrProxyProtocol
	}
	id, op := packet.Children[0], packet.Children[1]
	number, ok := id.Value.(int64)
	if !ok || number != tracker.id || number <= 0 || id.ClassType != ber.ClassUniversal || id.TagType != ber.TypePrimitive || id.Tag != ber.TagInteger ||
		op.ClassType != ber.ClassApplication || op.TagType != ber.TypeConstructed || op.Tag != tracker.response || tracker.reply ||
		len(op.Children) < 3 || !validLDAPResult(op) {
		return true, ErrProxyProtocol
	}
	// A correlated LDAPResult is authoritative even if subsequent extensions,
	// duplicate frames or transport teardown fail.
	code := op.Children[0].Value.(int64)
	tracker.reply, tracker.code = true, uint16(code)
	var resultErr error
	if code == ldap.LDAPResultReferral {
		resultErr = ErrMutationReferral
	}
	if len(op.Children) > 3 {
		if len(op.Children) != 4 || code != ldap.LDAPResultReferral {
			return true, ErrProxyProtocol
		}
		referrals := op.Children[3]
		if referrals.ClassType != ber.ClassContext || referrals.TagType != ber.TypeConstructed || referrals.Tag != 3 || len(referrals.Children) == 0 {
			return true, ErrProxyProtocol
		}
		for _, url := range referrals.Children {
			if !mutationOctet(url) {
				return true, ErrProxyProtocol
			}
		}
	}
	if len(packet.Children) == 3 {
		controls := packet.Children[2]
		if controls.ClassType != ber.ClassContext || controls.TagType != ber.TypeConstructed || controls.Tag != 0 || len(controls.Children) > len(tracker.controls) {
			return true, ErrUnsupportedResponseControl
		}
		seen := make(map[string]struct{}, len(controls.Children))
		for _, control := range controls.Children {
			if control.ClassType != ber.ClassUniversal || control.TagType != ber.TypeConstructed || control.Tag != ber.TagSequence || len(control.Children) < 1 || len(control.Children) > 3 {
				return true, ErrProxyProtocol
			}
			oid, ok := control.Children[0].Value.(string)
			if !ok || !mutationOctet(control.Children[0]) {
				return true, ErrProxyProtocol
			}
			if _, ok := tracker.controls[oid]; !ok {
				return true, ErrUnsupportedResponseControl
			}
			if _, duplicate := seen[oid]; duplicate {
				return true, ErrUnsupportedResponseControl
			}
			seen[oid] = struct{}{}
			next := 1
			if next < len(control.Children) && control.Children[next].Tag == ber.TagBoolean {
				value := control.Children[next]
				if _, ok := value.Value.(bool); !ok || value.ClassType != ber.ClassUniversal || value.TagType != ber.TypePrimitive {
					return true, ErrProxyProtocol
				}
				next++
			}
			if next < len(control.Children) {
				if !mutationOctet(control.Children[next]) {
					return true, ErrProxyProtocol
				}
				next++
			}
			if next != len(control.Children) {
				return true, ErrProxyProtocol
			}
		}
	}
	return true, resultErr
}

func mutationOctet(packet *ber.Packet) bool {
	_, ok := packet.Value.(string)
	return ok && packet.ClassType == ber.ClassUniversal && packet.TagType == ber.TypePrimitive && packet.Tag == ber.TagOctetString
}

var (
	ErrMutationOutcomeUnknown = errors.New("LDAP mutation may have been applied; reconciliation required")
	ErrMutationReferral       = errors.New("LDAP mutation referral rejected")
)
