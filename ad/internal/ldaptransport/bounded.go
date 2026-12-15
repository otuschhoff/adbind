// Package ldaptransport establishes and bounds protected LDAP connections.
package ldaptransport

import (
	"errors"
	"fmt"
	"net"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/internal/berwire"
	"github.com/otuschhoff/ldap/v3"
)

// ProxyFrameLimit is the default maximum size of a bounded LDAP frame.
const ProxyFrameLimit = berwire.SnapshotLimit

// ValidateBER bounds a complete BER snapshot before a dependency decoder can
// allocate or recurse. It also permits concatenated LDAP messages.
func ValidateBER(frame []byte) error {
	return berwire.Validate(frame) //nolint:wrapcheck // This compatibility entry point preserves BER errors, including io.ErrUnexpectedEOF.
}

var (
	// ErrProxyProtocol indicates an invalid LDAP frame or operation.
	ErrProxyProtocol = errors.New("invalid bounded LDAP protocol")
	// ErrUnsupportedResponseControl indicates a response control outside the operation's policy.
	ErrUnsupportedResponseControl = errors.New("unsupported LDAP response control")
)

type boundedLDAPConn struct {
	net.Conn
	frame          []byte
	administrative bool
	maxFrameBytes  int
	maxNodes       int
	frameError     func(error)
	mutation       *MutationTracker
}

// ProxyFrames bounds and validates decrypted LDAP before the dependency's BER
// decoder can allocate from peer-supplied lengths or recurse into nested values.
func ProxyFrames(conn net.Conn) net.Conn { return &boundedLDAPConn{Conn: conn} }

func profileFrames(conn net.Conn, maxFrameBytes, maxNodes int, frameError func(error), mutation *MutationTracker) net.Conn {
	return &boundedLDAPConn{Conn: conn, maxFrameBytes: maxFrameBytes, maxNodes: maxNodes, frameError: frameError, mutation: mutation}
}

func (c *boundedLDAPConn) Write(body []byte) (int, error) {
	if c.mutation != nil {
		return c.mutation.write(c.Conn, body)
	}
	return c.Conn.Write(body) //nolint:wrapcheck // This frame reader passes write errors through unchanged.
}

// AdministrativeFrames retains proxy BER bounds but permits only the host
// provisioning operation's additional Add/Modify result messages.
func AdministrativeFrames(conn net.Conn) net.Conn {
	return &boundedLDAPConn{Conn: conn, administrative: true}
}

func (c *boundedLDAPConn) Read(output []byte) (int, error) {
	if len(output) == 0 {
		return 0, nil
	}
	if err := c.ensureFrame(); err != nil {
		return 0, err
	}
	n := copy(output, c.frame)
	c.frame = c.frame[n:]
	return n, nil
}

func (c *boundedLDAPConn) ensureFrame() error {
	if len(c.frame) != 0 {
		return nil
	}
	frame, err := c.readFrame()
	if err == nil {
		c.frame = frame
		return nil
	}
	if c.mutation != nil {
		c.mutation.RecordError(err)
	}
	if c.frameError != nil {
		c.frameError(err)
	}
	return err
}

func (c *boundedLDAPConn) readFrame() ([]byte, error) {
	limit, nodes := c.maxFrameBytes, c.maxNodes
	if limit == 0 {
		limit = ProxyFrameLimit
	}
	if nodes == 0 {
		nodes = 8192
	}
	frame, header, err := readLDAPEnvelope(c.Conn, limit)
	if err != nil {
		return nil, err
	}
	if c.mutation != nil {
		nodes = c.mutation.responseNodes(nodes)
	}
	if boundErr := berwire.BoundedWithLimit(frame[header:], nodes); boundErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrProxyProtocol, boundErr)
	}
	if shapeErr := c.responseShape(frame); shapeErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrProxyProtocol, shapeErr)
	}
	return frame, nil
}

func (c *boundedLDAPConn) responseShape(frame []byte) error {
	if c.mutation != nil {
		handled, err := c.mutation.responseShape(frame)
		if handled || err != nil {
			return err
		}
	}
	return boundedResponseShape(frame, c.administrative)
}

func proxyResponseShape(frame []byte) error {
	return boundedResponseShape(frame, false)
}

func boundedResponseShape(frame []byte, administrative bool) error {
	packet, err := ber.DecodePacketErr(frame)
	invalid := errors.New("invalid bounded upstream LDAP response shape")
	if err != nil || packet == nil || len(packet.Children) < 2 || len(packet.Children) > 3 {
		return invalid
	}
	id, op := packet.Children[0], packet.Children[1]
	messageID, ok := id.Value.(int64)
	if !ok || messageID < 0 || messageID > 0x7fffffff || id.ClassType != ber.ClassUniversal || id.TagType != ber.TypePrimitive || id.Tag != ber.TagInteger || op.ClassType != ber.ClassApplication || op.TagType != ber.TypeConstructed {
		return invalid
	}
	if !validBoundedResponseOp(op, administrative) {
		return invalid
	}
	if len(packet.Children) == ldapEnvelopeNoCtrl {
		return nil
	}
	if op.Tag != ldap.ApplicationSearchResultDone {
		return invalid
	}
	return boundedPagingReceipt(packet.Children[2], invalid)
}

func validBoundedResponseOp(op *ber.Packet, administrative bool) bool {
	// Application tag numbers are a different namespace from BER's universal tags.
	switch uint64(op.Tag) {
	case ldap.ApplicationAddResponse, ldap.ApplicationModifyResponse:
		_, valid := ldapResultCode(op)
		return administrative && len(op.Children) == 3 && valid
	case ldap.ApplicationSearchResultEntry:
		return validSearchEntry(op)
	case ldap.ApplicationBindResponse, ldap.ApplicationSearchResultDone, ldap.ApplicationExtendedResponse:
		_, valid := ldapResultCode(op)
		return valid
	case ldap.ApplicationSearchResultReference:
		return len(op.Children) != 0 && allLDAPOctets(op.Children)
	default:
		return false
	}
}

func validSearchEntry(op *ber.Packet) bool {
	if len(op.Children) != 2 || !ldapOctet(op.Children[0]) || !universalConstructed(op.Children[1], ber.TagSequence) {
		return false
	}
	for _, attr := range op.Children[1].Children {
		if !universalConstructed(attr, ber.TagSequence) || len(attr.Children) != 2 || !ldapOctet(attr.Children[0]) ||
			!universalConstructed(attr.Children[1], ber.TagSet) || !allLDAPOctets(attr.Children[1].Children) {
			return false
		}
	}
	return true
}

func boundedPagingReceipt(controls *ber.Packet, invalid error) error {
	if controls.ClassType != ber.ClassContext || controls.Tag != 0 || controls.TagType != ber.TypeConstructed {
		return invalid
	}
	if len(controls.Children) > 1 {
		return fmt.Errorf("%w: duplicate or unexpected paging receipts", invalid)
	}
	malformed := fmt.Errorf("%w: malformed paging receipt", invalid)
	if len(controls.Children) == 0 {
		return malformed
	}
	control := controls.Children[0]
	if !universalConstructed(control, ber.TagSequence) || len(control.Children) < 1 || len(control.Children) > 3 || !ldapOctet(control.Children[0]) {
		return malformed
	}
	if control.Children[0].Value != ldap.ControlTypePaging {
		return ErrUnsupportedResponseControl
	}
	if len(control.Children) < 2 || (len(control.Children) == 3 && !ldapBoolean(control.Children[1])) {
		return malformed
	}
	return boundedPagingValue(control.Children[len(control.Children)-1], invalid, malformed)
}

const maxPagingCookieBytes = 4096

func boundedPagingValue(value *ber.Packet, invalid, malformed error) error {
	if !ldapOctet(value) || len(value.ByteValue) > 8192 || boundedBER(value.ByteValue) != nil {
		return malformed
	}
	page, err := ber.DecodePacketErr(value.ByteValue)
	if err != nil || page == nil || !universalConstructed(page, ber.TagSequence) || len(page.Children) != 2 ||
		page.Children[0].Tag != ber.TagInteger || page.Children[0].TagType != ber.TypePrimitive || !ldapOctet(page.Children[1]) {
		return malformed
	}
	if len(page.Children[1].ByteValue) > maxPagingCookieBytes {
		return fmt.Errorf("%w: oversized paging cookie", invalid)
	}
	if estimate, ok := page.Children[0].Value.(int64); !ok || estimate < 0 || estimate > 0x7fffffff || page.Children[0].ClassType != ber.ClassUniversal {
		return malformed
	}
	return nil
}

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
	if !ok || code < 0 || code > 65535 {
		return 0, false
	}
	return uint16(code), ldapOctet(op.Children[1]) && ldapOctet(op.Children[2])
}

func boundedBER(body []byte) error {
	return berwire.Bounded(body) //nolint:wrapcheck // Retain the BER validator's error identity.
}
