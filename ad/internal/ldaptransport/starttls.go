package ldaptransport

import (
	"errors"
	"fmt"
	"io"
	"net"

	ber "github.com/go-asn1-ber/asn1-ber"
)

const (
	startTLSOID         = "1.3.6.1.4.1.1466.20037"
	maxStartTLSResponse = 64 << 10
)

// Negotiate before creating the LDAP client so TLS and IO errors keep their
// original types; the LDAP dependency erases handshake causes in StartTLS.
func negotiateStartTLS(conn net.Conn) (resultErr error) {
	request := ber.NewSequence("LDAPMessage")
	request.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, "messageID"))
	extended := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 23, nil, "ExtendedRequest")
	extended.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, startTLSOID, "requestName"))
	request.AppendChild(extended)
	body := request.Bytes()
	finish := startExchange(conn, "start_tls")
	response := false
	defer func() { finish(response, resultErr) }()
	if written, err := conn.Write(body); err != nil {
		return err //nolint:wrapcheck // Preserve the wire error for outage classification.
	} else if written != len(body) {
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
	header := make([]byte, 2, 6)
	if n, err := io.ReadFull(reader, header); err != nil {
		if n != 0 {
			return nil, 0, ErrProxyProtocol
		}
		return nil, 0, err //nolint:wrapcheck // Preserve EOF before any bytes were read.
	}
	if header[0] != 0x30 {
		return nil, 0, ErrProxyProtocol
	}
	if header[1]&0x80 != 0 {
		width := int(header[1] & 0x7f)
		if width == 0 || width > 4 {
			return nil, 0, ErrProxyProtocol
		}
		header = append(header, make([]byte, width)...)
		if _, err := io.ReadFull(reader, header[2:]); err != nil {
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
	if len(body) < 2 {
		return 0, 0, errors.New("truncated LDAP BER element")
	}
	header, length := 2, int(body[1])
	if body[1]&0x80 != 0 {
		width := int(body[1] & 0x7f)
		if width == 0 || width > 4 || len(body) < 2+width {
			return 0, 0, errors.New("invalid LDAP BER length")
		}
		header = 2 + width
		var bounded int64
		for _, octet := range body[2:header] {
			bounded = bounded<<8 | int64(octet)
		}
		if bounded > int64(limit) {
			return 0, 0, errors.New("LDAP BER length exceeds bounded frame limit")
		}
		length = int(bounded)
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
	id, remaining, err := takeElement(body, 0x02)
	value, integerErr := responseInteger(id)
	if err != nil || integerErr != nil || value != 1 {
		return errors.New("StartTLS response has an unexpected message ID")
	}
	response, remaining, err := takeElement(remaining, 0x78)
	if err != nil {
		return err
	}
	if len(remaining) > 0 {
		_, remaining, err = takeElement(remaining, 0xa0)
		if err != nil || len(remaining) != 0 {
			return errors.New("invalid StartTLS response controls")
		}
	}
	return validateStartTLSResult(response)
}

func validateStartTLSResult(response []byte) error {
	code, response, err := takeElement(response, 0x0a)
	result, integerErr := responseInteger(code)
	if err != nil || integerErr != nil {
		return errors.New("invalid StartTLS LDAP result code")
	}
	if result != 0 {
		return fmt.Errorf("DC refused StartTLS (LDAP result code %d); verified TLS is required", result)
	}
	for i := 0; i < 2; i++ {
		_, response, err = takeElement(response, 0x04)
		if err != nil {
			return err
		}
	}
	if len(response) > 0 && response[0] == 0x8a {
		var name []byte
		name, response, err = takeElement(response, 0x8a)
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
	if len(encoded) == 0 || len(encoded) > 4 || encoded[0]&128 != 0 {
		return 0, errors.New("invalid bounded nonnegative LDAP integer")
	}
	var value uint32
	for _, octet := range encoded {
		value = value<<8 | uint32(octet)
	}
	return value, nil
}
