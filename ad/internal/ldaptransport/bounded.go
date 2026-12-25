// Package ldaptransport establishes and bounds protected LDAP connections.
package ldaptransport

import (
	"errors"
	"fmt"
	"math"
	"net"
	"sync"

	"github.com/otuschhoff/adbind/ad/internal/berwire"
	"github.com/otuschhoff/ldap/v3"
)

// ProxyFrameLimit is the default maximum size of a bounded LDAP frame.
const (
	ProxyFrameLimit        = berwire.SnapshotLimit
	defaultMaxBERNodes     = 8192
	maxPagingValueBytes    = 8192
	maxPagingCookieBytes   = 4096
	berTagNumberMask       = 0x1f
	berClassConstructMask  = 0xe0
	berAppConstructedClass = 0x60
	berTagBooleanByte      = 0x01
	berTagSetByte          = 0x31
	maxBERIntBytes         = 8
)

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

	errInvalidResponseShape    = errors.New("invalid bounded upstream LDAP response shape")
	errMalformedPagingReceipt  = fmt.Errorf("%w: malformed paging receipt", errInvalidResponseShape)
	errDuplicatePagingReceipts = fmt.Errorf("%w: duplicate or unexpected paging receipts", errInvalidResponseShape)
	errOversizedPagingCookie   = fmt.Errorf("%w: oversized paging cookie", errInvalidResponseShape)
)

type boundedLDAPConn struct {
	net.Conn
	readMu         sync.Mutex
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
	if c == nil || c.Conn == nil {
		return 0, net.ErrClosed
	}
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

// Close closes the underlying connection first (unblocking any active Read)
// and then releases any buffered frame bytes under readMu.
func (c *boundedLDAPConn) Close() error {
	if c == nil {
		return nil
	}
	var err error
	if c.Conn != nil {
		err = c.Conn.Close()
	}
	c.readMu.Lock()
	c.frame = nil
	c.readMu.Unlock()
	return err //nolint:wrapcheck // Preserve the underlying socket close error.
}

func (c *boundedLDAPConn) Read(output []byte) (int, error) {
	if c == nil || c.Conn == nil {
		return 0, net.ErrClosed
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(output) == 0 {
		return 0, nil
	}
	if err := c.ensureFrame(); err != nil {
		return 0, err
	}
	n := copy(output, c.frame)
	c.frame = c.frame[n:]
	if len(c.frame) == 0 {
		// Release the backing array immediately so idle pooled sessions do not pin
		// multi-MiB response frames in memory between reads.
		c.frame = nil
	}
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
	if limit <= 0 {
		limit = ProxyFrameLimit
	}
	if nodes <= 0 {
		nodes = defaultMaxBERNodes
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

// boundedResponseShape validates the LDAPMessage envelope, protocolOp, and
// optional paging control directly on raw BER bytes so search-entry reads avoid
// allocating a second *ber.Packet tree ahead of go-ldap's decoder.
func boundedResponseShape(frame []byte, administrative bool) error {
	tag, body, trailing, ok := takeRawBER(frame)
	if !ok || tag != berTagSequence || len(trailing) != 0 {
		return errInvalidResponseShape
	}
	idTag, idBody, rest, ok := takeRawBER(body)
	if !ok || idTag != berTagInteger {
		return errInvalidResponseShape
	}
	messageID, ok := parseRawBERInt(idBody)
	if !ok || messageID < 0 || messageID > math.MaxInt32 {
		return errInvalidResponseShape
	}
	opTagByte, opBody, ctrlRest, ok := takeRawBER(rest)
	if !ok || opTagByte&berClassConstructMask != berAppConstructedClass {
		return errInvalidResponseShape
	}
	opTag := uint64(opTagByte & berTagNumberMask)
	if !validBoundedResponseOpRaw(opTag, opBody, administrative) {
		return errInvalidResponseShape
	}
	if len(ctrlRest) == 0 {
		return nil
	}
	if opTag != ldap.ApplicationSearchResultDone {
		return errInvalidResponseShape
	}
	ctrlTag, ctrlBody, afterCtrl, ok := takeRawBER(ctrlRest)
	if !ok || ctrlTag != berTagControls || len(afterCtrl) != 0 {
		return errInvalidResponseShape
	}
	return boundedPagingReceiptRaw(ctrlBody)
}

func validBoundedResponseOpRaw(opTag uint64, opBody []byte, administrative bool) bool {
	// Application tag numbers are a different namespace from BER's universal tags.
	switch opTag {
	case ldap.ApplicationAddResponse, ldap.ApplicationModifyResponse:
		if !administrative {
			return false
		}
		rest, ok := validRawLDAPResultPrefix(opBody)
		return ok && len(rest) == 0
	case ldap.ApplicationSearchResultEntry:
		return validRawSearchEntry(opBody)
	case ldap.ApplicationBindResponse, ldap.ApplicationSearchResultDone, ldap.ApplicationExtendedResponse:
		_, ok := validRawLDAPResultPrefix(opBody)
		return ok
	case ldap.ApplicationSearchResultReference:
		return len(opBody) != 0 && allRawOctetStrings(opBody)
	default:
		return false
	}
}

func validRawLDAPResultPrefix(body []byte) ([]byte, bool) {
	codeTag, codeBody, rest, ok := takeRawBER(body)
	if !ok || codeTag != berTagEnumerated {
		return nil, false
	}
	code, ok := parseRawBERInt(codeBody)
	if !ok || code < 0 || code > math.MaxUint16 {
		return nil, false
	}
	dnTag, _, rest, ok := takeRawBER(rest)
	if !ok || dnTag != berTagOctetString {
		return nil, false
	}
	msgTag, _, rest, ok := takeRawBER(rest)
	if !ok || msgTag != berTagOctetString {
		return nil, false
	}
	return rest, true
}

func validRawSearchEntry(body []byte) bool {
	dnTag, _, rest, ok := takeRawBER(body)
	if !ok || dnTag != berTagOctetString {
		return false
	}
	attrsTag, attrsBody, trailing, ok := takeRawBER(rest)
	if !ok || attrsTag != berTagSequence || len(trailing) != 0 {
		return false
	}
	for len(attrsBody) > 0 {
		attrTag, attrBody, nextAttrs, ok := takeRawBER(attrsBody)
		if !ok || attrTag != berTagSequence {
			return false
		}
		nameTag, _, valRest, ok := takeRawBER(attrBody)
		if !ok || nameTag != berTagOctetString {
			return false
		}
		setTag, setBody, afterSet, ok := takeRawBER(valRest)
		if !ok || setTag != berTagSetByte || len(afterSet) != 0 || !allRawOctetStrings(setBody) {
			return false
		}
		attrsBody = nextAttrs
	}
	return true
}

func allRawOctetStrings(body []byte) bool {
	for len(body) > 0 {
		tag, _, rest, ok := takeRawBER(body)
		if !ok || tag != berTagOctetString {
			return false
		}
		body = rest
	}
	return true
}

func boundedPagingReceiptRaw(controlsBody []byte) error {
	if len(controlsBody) == 0 {
		return errMalformedPagingReceipt
	}
	ctrlTag, ctrlBody, extra, ok := takeRawBER(controlsBody)
	if !ok {
		return errMalformedPagingReceipt
	}
	if len(extra) > 0 {
		return errDuplicatePagingReceipts
	}
	if ctrlTag != berTagSequence {
		return errMalformedPagingReceipt
	}
	oidTag, oidBody, rest, ok := takeRawBER(ctrlBody)
	if !ok || oidTag != berTagOctetString {
		return errMalformedPagingReceipt
	}
	if string(oidBody) != ldap.ControlTypePaging {
		return ErrUnsupportedResponseControl
	}
	if len(rest) == 0 {
		return errMalformedPagingReceipt
	}
	nextTag, nextBody, tail, ok := takeRawBER(rest)
	if !ok {
		return errMalformedPagingReceipt
	}
	if nextTag == berTagBooleanByte {
		if len(nextBody) != 1 || len(tail) == 0 {
			return errMalformedPagingReceipt
		}
		nextTag, nextBody, tail, ok = takeRawBER(tail)
		if !ok {
			return errMalformedPagingReceipt
		}
	}
	if len(tail) != 0 || nextTag != berTagOctetString {
		return errMalformedPagingReceipt
	}
	return boundedPagingValueRaw(nextBody)
}

func boundedPagingValueRaw(value []byte) error {
	if len(value) > maxPagingValueBytes || berwire.Bounded(value) != nil {
		return errMalformedPagingReceipt
	}
	seqTag, seqBody, afterSeq, ok := takeRawBER(value)
	if !ok || seqTag != berTagSequence || len(afterSeq) != 0 {
		return errMalformedPagingReceipt
	}
	estTag, estBody, rest, ok := takeRawBER(seqBody)
	if !ok || estTag != berTagInteger {
		return errMalformedPagingReceipt
	}
	estimate, ok := parseRawBERInt(estBody)
	if !ok || estimate < 0 || estimate > math.MaxInt32 {
		return errMalformedPagingReceipt
	}
	cookieTag, cookieBody, afterCookie, ok := takeRawBER(rest)
	if !ok || cookieTag != berTagOctetString || len(afterCookie) != 0 {
		return errMalformedPagingReceipt
	}
	if len(cookieBody) > maxPagingCookieBytes {
		return errOversizedPagingCookie
	}
	return nil
}

func takeRawBER(input []byte) (byte, []byte, []byte, bool) {
	if len(input) < berMinHeaderBytes || input[0]&berTagNumberMask == berTagNumberMask {
		return 0, nil, nil, false
	}
	length, header, err := elementLengthLimit(input, len(input))
	if err != nil || length > len(input)-header {
		return 0, nil, nil, false
	}
	return input[0], input[header : header+length], input[header+length:], true
}

func parseRawBERInt(body []byte) (int64, bool) {
	if len(body) == 0 || len(body) > maxBERIntBytes {
		return 0, false
	}
	var value int64
	if body[0]&berLongLengthBit != 0 {
		value = -1
	}
	for _, b := range body {
		value = (value << berOctetBits) | int64(b)
	}
	return value, true
}
