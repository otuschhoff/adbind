package ldaptransport

import (
	"errors"
	"fmt"
	"io"
	"net"
)

const (
	startTLSOID         = "1.3.6.1.4.1.1466.20037"
	maxStartTLSResponse = 64 << 10

	berMinHeaderBytes    = 2
	berMaxHeaderBytes    = 6
	berLengthMask        = 0x7f
	berLongLengthBit     = 0x80
	berMaxLengthWidth    = 4
	berOctetBits         = 8
	berTagSequence       = 0x30
	berTagInteger        = 0x02
	berTagOctetString    = 0x04
	berTagEnumerated     = 0x0a
	berTagControls       = 0xa0
	berTagExtendedResp   = 0x78
	berTagExtendedOID    = 0x8a
	berTagBindResp       = 0x61
	berTagSASLCreds      = 0x87
	berTagReferral       = 3
	ldapVersion3         = 3
	ldapBindAuthSASL     = 3
	ldapResultSASLInProg = 14
	ldapResultSuccess    = 0
	ldapResultFields     = 3
	ldapEnvelopeWithCtrl = 3
)

// startTLSRequestBER is the invariant RFC 4511 §4.14 StartTLS ExtendedRequest:
//
//	SEQUENCE (0x30, len 0x1d) {
//	  INTEGER (0x02, len 0x01) = 1
//	  [APPLICATION 23] CONSTRUCTED (0x77, len 0x18) {
//	    [CONTEXT 0] PRIMITIVE (0x80, len 0x16) = "1.3.6.1.4.1.1466.20037"
//	  }
//	}
//
// Precomputing this fixed 31-byte frame avoids 5+ per-dial BER heap allocations
// and removes the asn1-ber dependency from StartTLS negotiation.
//
//nolint:gochecknoglobals // Immutable RFC 4511 StartTLS wire frame.
var startTLSRequestBER = [31]byte{
	0x30, 0x1d,
	0x02, 0x01, 0x01,
	0x77, 0x18,
	0x80, 0x16,
	'1', '.', '3', '.', '6', '.', '1', '.', '4', '.', '1', '.', '1', '4', '6', '6', '.', '2', '0', '0', '3', '7',
}

// Negotiate before creating the LDAP client so TLS and IO errors keep their
// original types; the LDAP dependency erases handshake causes in StartTLS.
func negotiateStartTLS(conn net.Conn) (resultErr error) {
	if conn == nil {
		return net.ErrClosed
	}
	finish := startExchange(conn, "start_tls")
	response := false
	defer func() { finish(response, resultErr) }()
	if written, err := conn.Write(startTLSRequestBER[:]); err != nil {
		return err //nolint:wrapcheck // Preserve the wire error for outage classification.
	} else if written != len(startTLSRequestBER) {
		return io.ErrShortWrite
	}
	body, err := readLDAPFrame(conn, maxStartTLSResponse)
	if err != nil {
		return fmt.Errorf("StartTLS response: %w", err)
	}
	response = true
	return validateStartTLSResponse(body)
}

func readLDAPFrame(reader io.Reader, limit int) ([]byte, error) {
	frame, header, err := readLDAPEnvelope(reader, limit)
	if err != nil {
		return nil, err
	}
	return frame[header:], nil
}

func readLDAPEnvelope(reader io.Reader, limit int) ([]byte, int, error) {
	if reader == nil || limit < berMinHeaderBytes {
		return nil, 0, ErrProxyProtocol
	}
	// Keep the 2..6-byte BER envelope header on the stack to avoid two tiny heap
	// allocations on every LDAP response frame.
	var headerBuf [berMaxHeaderBytes]byte
	header := headerBuf[:berMinHeaderBytes]
	if n, err := io.ReadFull(reader, header); err != nil {
		if n != 0 {
			return nil, 0, ErrProxyProtocol
		}
		return nil, 0, err //nolint:wrapcheck // Preserve EOF before any bytes were read.
	}
	if header[0] != berTagSequence {
		return nil, 0, ErrProxyProtocol
	}
	if header[1]&berLongLengthBit != 0 {
		width := int(header[1] & berLengthMask)
		if width == 0 || width > berMaxLengthWidth {
			return nil, 0, ErrProxyProtocol
		}
		header = headerBuf[:berMinHeaderBytes+width]
		if _, err := io.ReadFull(reader, header[berMinHeaderBytes:]); err != nil {
			return nil, 0, ErrProxyProtocol
		}
	}
	length, _, err := elementLengthLimit(header, limit)
	if err != nil || length > limit-len(header) {
		return nil, 0, ErrProxyProtocol
	}
	frame := make([]byte, len(header)+length)
	copy(frame, header)
	if _, err := io.ReadFull(reader, frame[len(header):]); err != nil {
		return nil, 0, ErrProxyProtocol
	}
	return frame, len(header), nil
}

func elementLength(body []byte) (int, int, error) {
	return elementLengthLimit(body, maxSASLFrame)
}

func elementLengthLimit(body []byte, limit int) (int, int, error) {
	if len(body) < berMinHeaderBytes {
		return 0, 0, errors.New("truncated LDAP BER element")
	}
	header, length := berMinHeaderBytes, int(body[1])
	if body[1]&berLongLengthBit != 0 {
		width := int(body[1] & berLengthMask)
		if width == 0 || width > berMaxLengthWidth || len(body) < berMinHeaderBytes+width {
			return 0, 0, errors.New("invalid LDAP BER length")
		}
		header = berMinHeaderBytes + width
		var bounded int64
		for _, octet := range body[berMinHeaderBytes:header] {
			bounded = bounded<<berOctetBits | int64(octet)
		}
		if bounded > int64(limit) {
			return 0, 0, errors.New("LDAP BER length exceeds bounded frame limit")
		}
		length = int(bounded)
	}
	if length > limit {
		return 0, 0, errors.New("LDAP BER length exceeds bounded frame limit")
	}
	return length, header, nil
}

func takeElement(body []byte, expected byte) ([]byte, []byte, error) {
	length, header, err := elementLength(body)
	if err != nil || body[0] != expected || length > len(body)-header {
		return nil, nil, errors.New("invalid LDAP response element")
	}
	return body[header : header+length], body[header+length:], nil
}

func validateStartTLSResponse(body []byte) error {
	id, remaining, err := takeElement(body, berTagInteger)
	value, integerErr := responseInteger(id)
	if err != nil || integerErr != nil || value != 1 {
		return errors.New("StartTLS response has an unexpected message ID")
	}
	response, remaining, err := takeElement(remaining, berTagExtendedResp)
	if err != nil {
		return err
	}
	if len(remaining) > 0 {
		_, remaining, err = takeElement(remaining, berTagControls)
		if err != nil || len(remaining) != 0 {
			return errors.New("invalid StartTLS response controls")
		}
	}
	return validateStartTLSResult(response)
}

func validateStartTLSResult(response []byte) error {
	code, response, err := takeElement(response, berTagEnumerated)
	result, integerErr := responseInteger(code)
	if err != nil || integerErr != nil {
		return errors.New("invalid StartTLS LDAP result code")
	}
	if result != ldapResultSuccess {
		return fmt.Errorf("DC refused StartTLS (LDAP result code %d); verified TLS is required", result)
	}
	for range 2 {
		_, response, err = takeElement(response, berTagOctetString)
		if err != nil {
			return err
		}
	}
	if len(response) > 0 && response[0] == berTagExtendedOID {
		var name []byte
		name, response, err = takeElement(response, berTagExtendedOID)
		if err != nil || string(name) != startTLSOID {
			return errors.New("StartTLS response has an unexpected responseName")
		}
	}
	if len(response) != 0 {
		return errors.New("StartTLS response contains unexpected application data")
	}
	return nil
}

func responseInteger(encoded []byte) (uint32, error) {
	if len(encoded) == 0 || len(encoded) > berMaxLengthWidth || encoded[0]&berLongLengthBit != 0 {
		return 0, errors.New("invalid bounded nonnegative LDAP integer")
	}
	var value uint32
	for _, octet := range encoded {
		value = value<<berOctetBits | uint32(octet)
	}
	return value, nil
}
