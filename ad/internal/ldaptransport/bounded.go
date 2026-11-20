package ldaptransport

import (
	"errors"
	"fmt"
	"net"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/ad/internal/berwire"
)

const ProxyFrameLimit = berwire.SnapshotLimit

// ValidateBER bounds a complete BER snapshot before a dependency decoder can
// allocate or recurse. It also permits concatenated LDAP messages.
func ValidateBER(frame []byte) error {
	return berwire.Validate(frame)
}

var (
	ErrProxyProtocol              = errors.New("invalid bounded LDAP protocol")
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
	return c.Conn.Write(body)
}

// AdministrativeFrames retains proxy BER bounds but permits only the host
// provisioning operation's additional Add/Modify result messages.
func AdministrativeFrames(conn net.Conn) net.Conn {
	return &boundedLDAPConn{Conn: conn, administrative: true}
}

func (c *boundedLDAPConn) Read(output []byte) (n int, err error) {
	defer func() {
		if c.mutation != nil {
			c.mutation.RecordError(err)
		}
		if err != nil && c.frameError != nil {
			c.frameError(err)
		}
	}()
	if len(output) == 0 {
		return 0, nil
	}
	if len(c.frame) == 0 {
		limit, nodes := c.maxFrameBytes, c.maxNodes
		if limit == 0 {
			limit = ProxyFrameLimit
		}
		if nodes == 0 {
			nodes = 8192
		}
		frame, header, err := readLDAPEnvelope(c.Conn, limit)
		if err != nil {
			return 0, err
		}
		if c.mutation != nil {
			nodes = c.mutation.responseNodes(nodes)
		}
		if err := berwire.BoundedWithLimit(frame[header:], nodes); err != nil {
			return 0, fmt.Errorf("%w: %w", ErrProxyProtocol, err)
		}
		mutation := false
		if c.mutation != nil {
			mutation, err = c.mutation.responseShape(frame)
			if err != nil {
				return 0, fmt.Errorf("%w: %w", ErrProxyProtocol, err)
			}
		}
		if !mutation {
			if err := boundedResponseShape(frame, c.administrative); err != nil {
				return 0, fmt.Errorf("%w: %w", ErrProxyProtocol, err)
			}
		}
		c.frame = frame
	}
	n = copy(output, c.frame)
	c.frame = c.frame[n:]
	return n, nil
}

func proxyResponseShape(frame []byte) error {
	return boundedResponseShape(frame, false)
}

func boundedResponseShape(frame []byte, administrative bool) error {
	packet, err := ber.DecodePacketErr(frame)
	invalid := errors.New("invalid bounded upstream LDAP response shape")
	if err != nil || len(packet.Children) < 2 || len(packet.Children) > 3 {
		return invalid
	}
	id, op := packet.Children[0], packet.Children[1]
	messageID, ok := id.Value.(int64)
	if !ok || messageID < 0 || messageID > 0x7fffffff || id.ClassType != ber.ClassUniversal || id.TagType != ber.TypePrimitive || id.Tag != ber.TagInteger || op.ClassType != ber.ClassApplication || op.TagType != ber.TypeConstructed {
		return invalid
	}
	octet := func(p *ber.Packet) bool {
		_, ok := p.Value.(string)
		return ok && p.ClassType == ber.ClassUniversal && p.TagType == ber.TypePrimitive && p.Tag == ber.TagOctetString
	}
	switch op.Tag {
	case ldap.ApplicationAddResponse, ldap.ApplicationModifyResponse:
		if !administrative || len(op.Children) != 3 || !validLDAPResult(op) {
			return invalid
		}
	case ldap.ApplicationSearchResultEntry:
		if len(op.Children) != 2 || !octet(op.Children[0]) || op.Children[1].Tag != ber.TagSequence || op.Children[1].ClassType != ber.ClassUniversal || op.Children[1].TagType != ber.TypeConstructed {
			return invalid
		}
		for _, attr := range op.Children[1].Children {
			if attr.Tag != ber.TagSequence || attr.ClassType != ber.ClassUniversal || attr.TagType != ber.TypeConstructed || len(attr.Children) != 2 || !octet(attr.Children[0]) || attr.Children[1].Tag != ber.TagSet || attr.Children[1].ClassType != ber.ClassUniversal || attr.Children[1].TagType != ber.TypeConstructed {
				return invalid
			}
			for _, value := range attr.Children[1].Children {
				if !octet(value) {
					return invalid
				}
			}
		}
	case ldap.ApplicationBindResponse, ldap.ApplicationSearchResultDone, ldap.ApplicationExtendedResponse:
		if len(op.Children) < 3 || op.Children[0].Tag != ber.TagEnumerated || op.Children[0].ClassType != ber.ClassUniversal || !octet(op.Children[1]) || !octet(op.Children[2]) {
			return invalid
		}
		if code, ok := op.Children[0].Value.(int64); !ok || code < 0 || code > 65535 || op.Children[0].TagType != ber.TypePrimitive {
			return invalid
		}
	case ldap.ApplicationSearchResultReference:
		if len(op.Children) == 0 {
			return invalid
		}
		for _, value := range op.Children {
			if !octet(value) {
				return invalid
			}
		}
	default:
		return invalid
	}
	if len(packet.Children) == 3 {
		if op.Tag != ldap.ApplicationSearchResultDone {
			return invalid
		}
		controls := packet.Children[2]
		if controls.ClassType != ber.ClassContext || controls.Tag != 0 || controls.TagType != ber.TypeConstructed {
			return invalid
		}
		if len(controls.Children) > 1 {
			return fmt.Errorf("%w: duplicate or unexpected paging receipts", invalid)
		}
		malformedReceipt := fmt.Errorf("%w: malformed paging receipt", invalid)
		if len(controls.Children) == 0 {
			return malformedReceipt
		}
		control := controls.Children[0]
		if control.Tag != ber.TagSequence || control.ClassType != ber.ClassUniversal || control.TagType != ber.TypeConstructed || len(control.Children) < 1 || len(control.Children) > 3 || !octet(control.Children[0]) {
			return malformedReceipt
		}
		if control.Children[0].Value != ldap.ControlTypePaging {
			return ErrUnsupportedResponseControl
		}
		if len(control.Children) < 2 {
			return malformedReceipt
		}
		if len(control.Children) == 3 {
			if _, ok := control.Children[1].Value.(bool); !ok || control.Children[1].Tag != ber.TagBoolean || control.Children[1].ClassType != ber.ClassUniversal || control.Children[1].TagType != ber.TypePrimitive {
				return malformedReceipt
			}
		}
		value := control.Children[len(control.Children)-1]
		if !octet(value) || len(value.ByteValue) > 8192 || boundedBER(value.ByteValue) != nil {
			return malformedReceipt
		}
		page, err := ber.DecodePacketErr(value.ByteValue)
		if err != nil || page.Tag != ber.TagSequence || page.ClassType != ber.ClassUniversal || page.TagType != ber.TypeConstructed || len(page.Children) != 2 || page.Children[0].Tag != ber.TagInteger || page.Children[0].TagType != ber.TypePrimitive || !octet(page.Children[1]) {
			return malformedReceipt
		}
		if len(page.Children[1].ByteValue) > 4096 {
			return fmt.Errorf("%w: oversized paging cookie", invalid)
		}
		if estimate, ok := page.Children[0].Value.(int64); !ok || estimate < 0 || estimate > 0x7fffffff || page.Children[0].ClassType != ber.ClassUniversal {
			return malformedReceipt
		}
	}
	return nil
}

func validLDAPResult(op *ber.Packet) bool {
	if len(op.Children) < 3 || op.Children[0].ClassType != ber.ClassUniversal ||
		op.Children[0].TagType != ber.TypePrimitive || op.Children[0].Tag != ber.TagEnumerated {
		return false
	}
	code, ok := op.Children[0].Value.(int64)
	if !ok || code < 0 || code > 65535 {
		return false
	}
	for _, value := range op.Children[1:3] {
		if _, ok := value.Value.(string); !ok || value.ClassType != ber.ClassUniversal ||
			value.TagType != ber.TypePrimitive || value.Tag != ber.TagOctetString {
			return false
		}
	}
	return true
}

func boundedBER(body []byte) error {
	return berwire.Bounded(body)
}
