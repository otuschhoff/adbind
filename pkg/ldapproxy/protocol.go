package ldapproxy

import (
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	ber "github.com/go-asn1-ber/asn1-ber"
)

const (
	// MaxFrame is the maximum accepted LDAP BER message size.
	MaxFrame = 1 << 20
	// StartTLSOID identifies the LDAP StartTLS extended request and response.
	StartTLSOID   = "1.3.6.1.4.1.1466.20037"
	disconnectOID = "1.3.6.1.4.1.1466.20036"
)

type element struct {
	tag     byte
	data    []byte
	encoded []byte
}

func take(input []byte) (element, []byte, error) {
	if len(input) < 2 || input[0]&31 == 31 {
		return element{}, nil, errors.New("invalid bounded LDAP BER tag")
	}
	header, size := 2, int64(input[1])
	if input[1]&128 != 0 {
		width := int(input[1] & 127)
		if width == 0 || width > 4 || len(input) < 2+width {
			return element{}, nil, errors.New("invalid bounded LDAP BER length")
		}
		header, size = 2+width, 0
		for _, octet := range input[2:header] {
			size = size<<8 | int64(octet)
		}
	}
	if size > MaxFrame || size > int64(len(input)-header) {
		return element{}, nil, errors.New("truncated or oversized LDAP element")
	}
	end := header + int(size)
	return element{tag: input[0], data: input[header:end], encoded: input[:end]}, input[end:], nil
}

func expected(input []byte, tag byte) ([]byte, []byte, error) {
	part, rest, err := take(input)
	if err != nil || part.tag != tag {
		return nil, nil, errors.New("unexpected LDAP element")
	}
	return part.data, rest, nil
}

func integer(data []byte) (int32, error) {
	if len(data) == 0 || len(data) > 4 || data[0]&128 != 0 {
		return 0, errors.New("invalid nonnegative LDAP integer")
	}
	var value uint32
	for _, octet := range data {
		value = value<<8 | uint32(octet)
	}
	if value > 0x7fffffff {
		return 0, errors.New("LDAP integer exceeds protocol range")
	}
	return int32(value), nil
}

func readFrame(reader io.Reader) ([]byte, error) {
	header := make([]byte, 2, 6)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, fmt.Errorf("read LDAP frame header: %w", err)
	}
	if header[0] != 0x30 {
		return nil, errors.New("LDAP frame must be a sequence")
	}
	size := int64(header[1])
	if header[1]&128 != 0 {
		width := int(header[1] & 127)
		if width == 0 || width > 4 {
			return nil, errors.New("invalid LDAP frame length")
		}
		header = append(header, make([]byte, width)...)
		if _, err := io.ReadFull(reader, header[2:]); err != nil {
			return nil, fmt.Errorf("read LDAP frame length: %w", err)
		}
		size = 0
		for _, octet := range header[2:] {
			size = size<<8 | int64(octet)
		}
	}
	if size == 0 || size > int64(MaxFrame-len(header)) {
		return nil, errors.New("LDAP frame exceeds 1 MiB limit")
	}
	frame := make([]byte, len(header)+int(size))
	copy(frame, header)
	if _, err := io.ReadFull(reader, frame[len(header):]); err != nil {
		clear(frame)
		return nil, fmt.Errorf("read LDAP frame payload: %w", err)
	}
	return frame, nil
}

type request struct {
	id          int32
	op          element
	controls    bool
	controlData []byte
}

func message(frame []byte) (request, error) {
	body, rest, err := expected(frame, 0x30)
	if err != nil || len(rest) != 0 {
		return request{}, errors.New("invalid LDAPMessage")
	}
	id, body, err := expected(body, 2)
	value, valueErr := integer(id)
	if err != nil || valueErr != nil || value == 0 {
		return request{}, errors.New("LDAP request message ID must be 1-2147483647")
	}
	op, body, err := take(body)
	if err != nil {
		return request{}, err
	}
	hasControls := len(body) > 0
	var controlData []byte
	if hasControls {
		controls, remaining, err := expected(body, 0xa0)
		if err != nil || len(remaining) != 0 || validateControls(controls) != nil {
			return request{}, errors.New("invalid LDAP controls")
		}
		controlData = controls
	}
	return request{id: value, op: op, controls: hasControls, controlData: controlData}, nil
}

func text(data []byte, limit int) (string, error) {
	if len(data) > limit || !utf8.Valid(data) {
		return "", errors.New("invalid bounded LDAP string")
	}
	for _, octet := range data {
		if octet == 0 {
			return "", errors.New("LDAP string contains NUL")
		}
	}
	return string(data), nil
}

func validateControls(body []byte) error {
	for count := 0; len(body) > 0; count++ {
		if count >= 16 {
			return errors.New("too many controls")
		}
		data, rest, err := expected(body, 0x30)
		if err != nil {
			return err
		}
		if err := validateControl(data); err != nil {
			return err
		}
		body = rest
	}
	return nil
}

func validateControl(data []byte) error {
	oid, data, err := expected(data, 4)
	if err != nil || len(oid) == 0 || len(oid) > 128 {
		return errors.New("invalid control OID")
	}
	for _, octet := range oid {
		if octet != '.' && (octet < '0' || octet > '9') {
			return errors.New("invalid control OID")
		}
	}
	if len(data) > 0 && data[0] == 1 {
		critical, next, err := expected(data, 1)
		if err != nil || len(critical) != 1 {
			return errors.New("invalid control criticality")
		}
		data = next
	}
	if len(data) == 0 {
		return nil
	}
	_, rest, valueErr := expected(data, 4)
	if valueErr != nil || len(rest) != 0 {
		return errors.New("invalid control value")
	}
	return nil
}

func envelope(id int32, operation *ber.Packet) *ber.Packet {
	packet := ber.NewSequence("LDAPMessage")
	packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(id), "messageID"))
	packet.AppendChild(operation)
	return packet
}

func result(id int32, tag byte, code uint16, diagnostic, oid string) []byte {
	return resultPacket(id, tag, code, diagnostic, oid).Bytes()
}

func resultPacket(id int32, tag byte, code uint16, diagnostic, oid string) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(tag&31), nil, "LDAPResult")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), "resultCode"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, diagnostic, "diagnostic"))
	if oid != "" {
		op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 10, oid, "responseName"))
	}
	return envelope(id, op)
}

type refusal struct {
	code    uint16
	message string
}

// Error returns the policy refusal text sent in an LDAP result.
func (e *refusal) Error() string               { return e.message }
func denied(code uint16, message string) error { return &refusal{code: code, message: message} }

func errorResult(err error) (uint16, string) {
	var refusal *refusal
	if errors.As(err, &refusal) {
		return refusal.code, refusal.message
	}
	return 2, fmt.Sprintf("invalid LDAP request: %s", err)
}
