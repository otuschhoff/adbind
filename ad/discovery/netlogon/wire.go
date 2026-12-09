package netlogon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/internal/berwire"
)

var (
	// ErrCLDAPProtocol identifies malformed or incomplete CLDAP responses.
	ErrCLDAPProtocol = errors.New("invalid CLDAP response")
	// ErrCLDAPUnsupported identifies responses outside the supported EX profile.
	ErrCLDAPUnsupported = errors.New("unsupported CLDAP netlogon response")
)

const (
	netlogonEXHeaderBytes        = 24
	netlogonEXTailBytes          = 8
	netlogonEXVersion            = 5 // NETLOGON_NT_VERSION_1 | NETLOGON_NT_VERSION_5EX.
	maxNetlogonNameBytes         = 255
	netlogonOpLogonEX            = 23
	netlogonOpUnknownEX          = 25
	applicationSearchRequest     = 3
	applicationSearchResultEntry = 4
	applicationSearchResultDone  = 5
	filterAnd                    = 0
	filterEqualityMatch          = 3
)

func buildNetlogonRequest(id int64) []byte {
	message := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	search := ber.Encode(ber.ClassApplication, ber.TypeConstructed, applicationSearchRequest, nil, "")
	search.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	for _, value := range []int{0, 0} {
		search.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, value, ""))
	}
	search.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, ""))
	search.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int(cldapTimeout.Seconds()), ""))
	search.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, false, ""))
	filter := ber.Encode(ber.ClassContext, ber.TypeConstructed, filterAnd, nil, "")
	equal := ber.Encode(ber.ClassContext, ber.TypeConstructed, filterEqualityMatch, nil, "")
	equal.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "NtVer", ""))
	// Request NT5/EX (0x6), not optional IP or closest-site extensions.
	equal.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "\x06\x00\x00\x00", ""))
	filter.AppendChild(equal)
	search.AppendChild(filter)
	attributes := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	attributes.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "Netlogon", ""))
	search.AppendChild(attributes)
	message.AppendChild(search)
	return message.Bytes()
}

type cldapResponse struct {
	id       int64
	netlogon *Response
	complete bool
}

func universalShape(packet *ber.Packet, kind ber.Type, tag ber.Tag) bool {
	return packet.ClassType == ber.ClassUniversal && packet.TagType == kind && packet.Tag == tag
}

func cldapOctet(packet *ber.Packet) bool {
	return universalShape(packet, ber.TypePrimitive, ber.TagOctetString)
}

func (response *cldapResponse) consume(datagram []byte) error {
	if len(datagram) == 0 || len(datagram) > maxCLDAPDatagram {
		return fmt.Errorf("%w: datagram size outside 1..%d", ErrCLDAPProtocol, maxCLDAPDatagram)
	}
	if err := berwire.Validate(datagram); err != nil {
		return fmt.Errorf("%w: %w", ErrCLDAPProtocol, err)
	}
	reader := bytes.NewReader(datagram)
	for reader.Len() > 0 {
		if response.complete {
			return fmt.Errorf("%w: trailing messages after completion", ErrCLDAPProtocol)
		}
		message, err := ber.ReadPacket(reader)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrCLDAPProtocol, err)
		}
		if err := response.consumeMessage(message); err != nil {
			return err
		}
	}
	return nil
}

func (response *cldapResponse) consumeMessage(message *ber.Packet) error {
	if !universalShape(message, ber.TypeConstructed, ber.TagSequence) || len(message.Children) != 2 {
		return ErrCLDAPProtocol
	}
	id, operation := message.Children[0], message.Children[1]
	value, ok := id.Value.(int64)
	if !ok || value != response.id || !universalShape(id, ber.TypePrimitive, ber.TagInteger) {
		return fmt.Errorf("%w: message ID mismatch", ErrCLDAPProtocol)
	}
	if operation.ClassType != ber.ClassApplication || operation.TagType != ber.TypeConstructed {
		return ErrCLDAPProtocol
	}
	//nolint:exhaustive // These are LDAP application tags, not BER universal tags.
	switch operation.Tag {
	case applicationSearchResultEntry:
		return response.consumeEntry(operation)
	case applicationSearchResultDone:
		return response.consumeDone(operation)
	default:
		return fmt.Errorf("%w: unexpected LDAP operation", ErrCLDAPProtocol)
	}
}

func (response *cldapResponse) consumeEntry(operation *ber.Packet) error {
	if response.netlogon != nil || len(operation.Children) != 2 ||
		!cldapOctet(operation.Children[0]) || len(operation.Children[0].ByteValue) != 0 {
		return ErrCLDAPProtocol
	}
	attributes := operation.Children[1]
	if !universalShape(attributes, ber.TypeConstructed, ber.TagSequence) || len(attributes.Children) != 1 {
		return fmt.Errorf("%w: expected one Netlogon attribute", ErrCLDAPProtocol)
	}
	attribute := attributes.Children[0]
	if !universalShape(attribute, ber.TypeConstructed, ber.TagSequence) || len(attribute.Children) != 2 ||
		!cldapOctet(attribute.Children[0]) || !strings.EqualFold(string(attribute.Children[0].ByteValue), "Netlogon") {
		return ErrCLDAPProtocol
	}
	values := attribute.Children[1]
	if !universalShape(values, ber.TypeConstructed, ber.TagSet) || len(values.Children) != 1 || !cldapOctet(values.Children[0]) {
		return ErrCLDAPProtocol
	}
	netlogon, err := parseNetlogonResponse(values.Children[0].ByteValue)
	response.netlogon = netlogon
	return err
}

func (response *cldapResponse) consumeDone(operation *ber.Packet) error {
	if len(operation.Children) != 3 || !universalShape(operation.Children[0], ber.TypePrimitive, ber.TagEnumerated) ||
		!cldapOctet(operation.Children[1]) || !cldapOctet(operation.Children[2]) {
		return ErrCLDAPProtocol
	}
	code, ok := operation.Children[0].Value.(int64)
	if !ok || code < 0 || code > 65535 {
		return ErrCLDAPProtocol
	}
	if code != 0 {
		return &ResultError{ResultCode: uint16(code)}
	}
	if response.netlogon == nil {
		return fmt.Errorf("%w: successful search without Netlogon entry", ErrCLDAPProtocol)
	}
	response.complete = true
	return nil
}

func parseNetlogonResponse(data []byte) (*Response, error) {
	if len(data) < netlogonEXHeaderBytes+netlogonEXTailBytes || len(data) > maxCLDAPDatagram {
		return nil, fmt.Errorf("%w: incomplete or oversized EX response", ErrCLDAPProtocol)
	}
	opcode := binary.LittleEndian.Uint16(data[:2])
	if opcode != netlogonOpLogonEX && opcode != netlogonOpUnknownEX {
		return nil, fmt.Errorf("%w: opcode %d", ErrCLDAPUnsupported, opcode)
	}
	if binary.LittleEndian.Uint16(data[2:4]) != 0 {
		return nil, fmt.Errorf("%w: nonzero reserved header", ErrCLDAPProtocol)
	}
	tail := data[len(data)-netlogonEXTailBytes:]
	if binary.LittleEndian.Uint32(tail[:4]) != netlogonEXVersion {
		return nil, fmt.Errorf("%w: only EX without optional extensions is supported", ErrCLDAPUnsupported)
	}
	if binary.LittleEndian.Uint16(tail[4:6]) != 0xffff || binary.LittleEndian.Uint16(tail[6:]) != 0xffff {
		return nil, fmt.Errorf("%w: invalid EX tokens", ErrCLDAPProtocol)
	}
	response := &Response{Opcode: opcode, CommandVersion: netlogonEXVersion, Flags: binary.LittleEndian.Uint32(data[4:8])}
	copy(response.DomainGUID[:], data[8:netlogonEXHeaderBytes])
	names := []*string{
		&response.ForestName, &response.DnsDomainName, &response.ComputerName,
		&response.DomainName, &response.NetbiosComputerName, &response.UserName, &response.ServerSite, &response.ClientSite,
	}
	offset := netlogonEXHeaderBytes
	boundaries := make(map[int]bool)
	for index, name := range names {
		value, next, err := netlogonName(data[:len(data)-netlogonEXTailBytes], offset, boundaries)
		if err != nil {
			return nil, fmt.Errorf("%w: name %d: %w", ErrCLDAPProtocol, index, err)
		}
		*name, offset = value, next
	}
	if offset != len(data)-netlogonEXTailBytes {
		return nil, fmt.Errorf("%w: trailing or unsupported EX fields", ErrCLDAPProtocol)
	}
	return response, nil
}

func netlogonName(data []byte, start int, boundaries map[int]bool) (string, int, error) {
	offset, next := start, -1
	seen := make(map[int]bool)
	var labels []string
	length := 0
	for offset < len(data) {
		if seen[offset] {
			return "", 0, errors.New("compression cycle")
		}
		seen[offset] = true
		boundaries[offset] = true
		size := int(data[offset])
		switch {
		case size == 0:
			next = firstNameEnd(next, offset+1)
			return strings.Join(labels, "."), next, nil
		case size&dnsCompressionMask == dnsCompressionMask:
			target, err := compressionTarget(data, offset, boundaries)
			if err != nil {
				return "", 0, err
			}
			next = firstNameEnd(next, offset+dnsCompressionPtrBytes)
			offset = target
			continue
		}
		label, err := netlogonLabel(data[offset+1:], size)
		if err != nil {
			return "", 0, err
		}
		if length > 0 {
			length++
		}
		length += size
		if length > maxNetlogonNameBytes {
			return "", 0, errors.New("decompressed name exceeds limit")
		}
		labels = append(labels, label)
		offset += size + 1
	}
	return "", 0, errors.New("unterminated name")
}

const (
	dnsCompressionMask       = 0xc0
	dnsCompressionOffsetMask = 0x3f
	dnsCompressionPtrBytes   = 2
	dnsCompressionHighShift  = 8
)

func firstNameEnd(next, candidate int) int {
	if next < 0 {
		return candidate
	}
	return next
}

func compressionTarget(data []byte, offset int, boundaries map[int]bool) (int, error) {
	if offset+1 >= len(data) {
		return 0, errors.New("truncated compression pointer")
	}
	target := int(data[offset]&dnsCompressionOffsetMask)<<dnsCompressionHighShift | int(data[offset+1])
	if target < netlogonEXHeaderBytes || target >= offset || !boundaries[target] {
		return 0, errors.New("compression pointer is not a prior name boundary")
	}
	return target, nil
}

func netlogonLabel(data []byte, size int) (string, error) {
	if size&0xc0 != 0 || size > len(data) {
		return "", errors.New("invalid or truncated label")
	}
	label := data[:size]
	if !utf8.Valid(label) || strings.IndexFunc(string(label), unicode.IsControl) >= 0 {
		return "", errors.New("invalid UTF-8 or control character in name")
	}
	return string(label), nil
}
