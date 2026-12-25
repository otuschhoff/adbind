package ldaptransport

import (
	"errors"
	"io"
	"maps"
	"math"
	"net"
	"sync"
	"sync/atomic"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/ldap/v3"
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

// Begin resets the tracker for one mutation and its permitted response controls.
func (tracker *MutationTracker) Begin(request, response ber.Tag, controls map[string]struct{}) {
	if tracker == nil {
		return
	}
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

const (
	mutationBaseResponseNodes   = 8
	mutationNodesPerControl     = 4
	mutationResultWithReferrals = 4
)

func (tracker *MutationTracker) responseNodes(nodes int) int {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if tracker.response == 0 {
		return nodes
	}
	if len(tracker.controls) > (math.MaxInt-mutationBaseResponseNodes)/mutationNodesPerControl {
		return math.MaxInt
	}
	return max(nodes, mutationBaseResponseNodes+mutationNodesPerControl*len(tracker.controls))
}

// Finish joins the pending write and returns the observed mutation outcome.
func (tracker *MutationTracker) Finish() (bool, bool, uint16, error) {
	if tracker == nil {
		return false, false, 0, nil
	}
	tracker.writeMu.Lock()
	defer tracker.writeMu.Unlock()
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	tracker.request, tracker.response = 0, 0
	tracker.controls = nil
	return tracker.sent.Load(), tracker.reply, tracker.code, tracker.cause
}

// RecordError retains causes the wire dependency otherwise flattens to strings.
func (tracker *MutationTracker) RecordError(err error) {
	if tracker == nil || err == nil {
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
		return connection.Write(body) //nolint:wrapcheck // An inactive tracker is a transparent write adapter.
	}
	packet, err := ber.DecodePacketErr(body)
	if err != nil || packet == nil || !universalConstructed(packet, ber.TagSequence) || len(packet.Children) < 2 {
		return 0, ErrProxyProtocol
	}
	op := packet.Children[1]
	if op.ClassType != ber.ClassApplication {
		return 0, ErrProxyProtocol
	}
	if op.Tag == ldap.ApplicationUnbindRequest {
		return connection.Write(body) //nolint:wrapcheck // Unbind is not a mutation; preserve the transport error.
	}
	// Per RFC 4511 §4.8, DelRequest is [APPLICATION 10] LDAPDN (primitive),
	// whereas Add/Modify/ModifyDN requests are constructed sequences.
	wantTagType := ber.TypeConstructed
	if request == ldap.ApplicationDelRequest {
		wantTagType = ber.TypePrimitive
	}
	if op.TagType != wantTagType || op.Tag != request {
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

func (tracker *MutationTracker) matchesResponseHeader(id, op *ber.Packet) bool {
	number, ok := id.Value.(int64)
	if !ok || number != tracker.id || number <= 0 {
		return false
	}
	if id.ClassType != ber.ClassUniversal || id.TagType != ber.TypePrimitive || id.Tag != ber.TagInteger {
		return false
	}
	return op.ClassType == ber.ClassApplication && op.TagType == ber.TypeConstructed &&
		op.Tag == tracker.response && !tracker.reply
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
	if !tracker.matchesResponseHeader(id, op) {
		return true, ErrProxyProtocol
	}
	code, valid := ldapResultCode(op)
	if !valid {
		return true, ErrProxyProtocol
	}
	// A correlated LDAPResult is authoritative even if subsequent extensions,
	// duplicate frames or transport teardown fail.
	tracker.reply, tracker.code = true, code
	if !validMutationReferral(op, code) {
		return true, ErrProxyProtocol
	}
	if len(packet.Children) == ldapEnvelopeWithCtrl {
		if controlsErr := tracker.validateControls(packet.Children[2]); controlsErr != nil {
			return true, controlsErr
		}
	}
	if code == ldap.LDAPResultReferral {
		return true, ErrMutationReferral
	}
	return true, nil
}

func validMutationReferral(op *ber.Packet, code uint16) bool {
	if len(op.Children) == ldapResultFields {
		return true
	}
	if len(op.Children) != mutationResultWithReferrals || code != ldap.LDAPResultReferral {
		return false
	}
	referrals := op.Children[3]
	return referrals.ClassType == ber.ClassContext && referrals.TagType == ber.TypeConstructed &&
		referrals.Tag == berTagReferral && len(referrals.Children) > 0 && allLDAPOctets(referrals.Children)
}

func (tracker *MutationTracker) validateControls(controls *ber.Packet) error {
	if controls.ClassType != ber.ClassContext || controls.TagType != ber.TypeConstructed || controls.Tag != 0 || len(controls.Children) > len(tracker.controls) {
		return ErrUnsupportedResponseControl
	}
	seen := make(map[string]struct{}, len(controls.Children))
	for _, control := range controls.Children {
		if !universalConstructed(control, ber.TagSequence) || len(control.Children) < 1 || len(control.Children) > 3 {
			return ErrProxyProtocol
		}
		oid, ok := control.Children[0].Value.(string)
		if !ok || !ldapOctet(control.Children[0]) {
			return ErrProxyProtocol
		}
		if _, allowed := tracker.controls[oid]; !allowed {
			return ErrUnsupportedResponseControl
		}
		if _, duplicate := seen[oid]; duplicate {
			return ErrUnsupportedResponseControl
		}
		seen[oid] = struct{}{}
		if !validMutationControlFields(control.Children[1:]) {
			return ErrProxyProtocol
		}
	}
	return nil
}

func validMutationControlFields(fields []*ber.Packet) bool {
	if len(fields) > 0 && fields[0].Tag == ber.TagBoolean {
		if !ldapBoolean(fields[0]) {
			return false
		}
		fields = fields[1:]
	}
	return len(fields) == 0 || (len(fields) == 1 && ldapOctet(fields[0]))
}

var (
	// ErrMutationOutcomeUnknown requires reconciliation before retrying a mutation.
	ErrMutationOutcomeUnknown = errors.New("LDAP mutation may have been applied; reconciliation required")
	// ErrMutationReferral indicates a referral instead of a local mutation result.
	ErrMutationReferral = errors.New("LDAP mutation referral rejected")
)

func universalConstructed(p *ber.Packet, tag ber.Tag) bool {
	return p.ClassType == ber.ClassUniversal && p.TagType == ber.TypeConstructed && p.Tag == tag
}

func ldapOctet(p *ber.Packet) bool {
	_, ok := p.Value.(string)
	return ok && p.ClassType == ber.ClassUniversal && p.TagType == ber.TypePrimitive && p.Tag == ber.TagOctetString
}

func ldapBoolean(p *ber.Packet) bool {
	_, ok := p.Value.(bool)
	return ok && p.ClassType == ber.ClassUniversal && p.TagType == ber.TypePrimitive && p.Tag == ber.TagBoolean
}

func allLDAPOctets(values []*ber.Packet) bool {
	for _, value := range values {
		if !ldapOctet(value) {
			return false
		}
	}
	return true
}

func ldapResultCode(op *ber.Packet) (uint16, bool) {
	if len(op.Children) < 3 || op.Children[0].ClassType != ber.ClassUniversal ||
		op.Children[0].TagType != ber.TypePrimitive || op.Children[0].Tag != ber.TagEnumerated {
		return 0, false
	}
	code, ok := op.Children[0].Value.(int64)
	if !ok || code < 0 || code > math.MaxUint16 {
		return 0, false
	}
	return uint16(code), ldapOctet(op.Children[1]) && ldapOctet(op.Children[2])
}
