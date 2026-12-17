package ldap

import (
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// Active Directory and RFC 4528 LDAP request control OIDs.
const (
	// ControlOIDShowDeleted is the Active Directory LDAP_SERVER_SHOW_DELETED_OID
	// control (MS-ADTS 3.1.1.3.4.1.14) that includes deleted/tombstone objects.
	ControlOIDShowDeleted = "1.2.840.113556.1.4.417"
	// ControlOIDSDFlags is the Active Directory LDAP_SERVER_SD_FLAGS_OID control
	// (MS-ADTS 3.1.1.3.4.1.11) selecting security descriptor portions.
	ControlOIDSDFlags = "1.2.840.113556.1.4.801"
	// ControlOIDAssertion is the RFC 4528 LDAP Assertion Control OID.
	ControlOIDAssertion = "1.3.6.1.1.12"
)

const (
	objectGUIDByteLen       = 16
	maxUSNChangedBytes      = 64
	berFilterTagAnd         = 0
	berFilterTagEquality    = 3
	assertionAttrObjectGUID = "objectGUID"
	assertionAttrUSNChanged = "uSNChanged"
)

type sdFlagsPayload struct {
	Flags int32
}

// ShowDeletedControl returns a critical LDAP_SERVER_SHOW_DELETED_OID search
// control so servers include deleted objects in search results.
func ShowDeletedControl() SearchControl {
	return SearchControl{
		OID:         ControlOIDShowDeleted,
		Criticality: true,
	}
}

// SDFlagsControl returns a critical LDAP_SERVER_SD_FLAGS_OID search control
// carrying an ASN.1 DER SEQUENCE { flags INTEGER }.
func SDFlagsControl(flags int32) SearchControl {
	return SearchControl{
		OID:         ControlOIDSDFlags,
		Criticality: true,
		Value:       encodeDERInt32Sequence(flags),
	}
}

func encodeDERInt32Sequence(v int32) []byte {
	const (
		asn1TagSequence = 0x30
		asn1TagInteger  = 0x02
		asn1SignBit     = 0x80
	)
	raw := [4]byte{
		byte(v >> 24), //nolint:gosec // Intentional big-endian byte extraction.
		byte(v >> 16), //nolint:gosec // Intentional big-endian byte extraction.
		byte(v >> 8),  //nolint:gosec // Intentional big-endian byte extraction.
		byte(v),       //nolint:gosec // Intentional big-endian byte extraction.
	}
	start := 0
	for start < 3 {
		if (raw[start] == 0x00 && raw[start+1]&asn1SignBit == 0) ||
			(raw[start] == 0xff && raw[start+1]&asn1SignBit != 0) {
			start++
			continue
		}
		break
	}
	intBytes := raw[start:]
	out := make([]byte, 0, 4+len(intBytes))
	out = append(out, asn1TagSequence, byte(2+len(intBytes)), asn1TagInteger, byte(len(intBytes))) //nolint:gosec // len(intBytes) is 1..4.
	out = append(out, intBytes...)
	return out
}

// DecodeSDFlagsControl decodes the flags integer from an
// LDAP_SERVER_SD_FLAGS_OID control. It returns (0, false) if the control has a
// different OID, an empty/malformed ASN.1 value, or trailing bytes.
func DecodeSDFlagsControl(control SearchControl) (int32, bool) {
	if control.OID != ControlOIDSDFlags || len(control.Value) == 0 {
		return 0, false
	}
	var payload sdFlagsPayload
	rest, err := asn1.Unmarshal(control.Value, &payload)
	if err != nil || len(rest) != 0 {
		return 0, false
	}
	return payload.Flags, true
}

// EncodeObjectVersionAssertion validates a 16-byte raw objectGUID and a
// non-empty uSNChanged value, and returns the BER-encoded RFC 4511 LDAP filter
// (&(objectGUID=<16-byte raw>)(uSNChanged=<usn>)) suitable for an RFC 4528
// Assertion Control value.
func EncodeObjectVersionAssertion(objectGUID []byte, usnChanged string) ([]byte, error) {
	if len(objectGUID) != objectGUIDByteLen {
		return nil, fmt.Errorf("objectGUID must be %d bytes, got %d", objectGUIDByteLen, len(objectGUID))
	}
	if usnChanged == "" || len(usnChanged) > maxUSNChangedBytes || !utf8.ValidString(usnChanged) ||
		strings.ContainsFunc(usnChanged, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
		return nil, errors.New("bounded non-empty uSNChanged without whitespace or control characters is required")
	}

	andFilter := ber.Encode(ber.ClassContext, ber.TypeConstructed, berFilterTagAnd, nil, "and")
	andFilter.AppendChild(berEqualityFilter(assertionAttrObjectGUID, objectGUID))
	andFilter.AppendChild(berEqualityFilter(assertionAttrUSNChanged, []byte(usnChanged)))
	return andFilter.Bytes(), nil
}

// ObjectVersionAssertionControl returns a critical RFC 4528 Assertion Control
// matching both objectGUID (16 raw bytes) and uSNChanged.
func ObjectVersionAssertionControl(objectGUID []byte, usnChanged string) (SearchControl, error) {
	value, err := EncodeObjectVersionAssertion(objectGUID, usnChanged)
	if err != nil {
		return SearchControl{}, err
	}
	return SearchControl{
		OID:         ControlOIDAssertion,
		Criticality: true,
		Value:       value,
	}, nil
}

// ToMutationControl converts a SearchControl into a caller-owned
// MutationControl so helpers such as [SDFlagsControl] and
// [ObjectVersionAssertionControl] can be attached directly to
// [MutationRequest.Controls].
func ToMutationControl(control SearchControl) MutationControl {
	return MutationControl{
		OID:      control.OID,
		Critical: control.Criticality,
		Value:    slices.Clone(control.Value),
	}
}

func berEqualityFilter(attr string, value []byte) *ber.Packet {
	eq := ber.Encode(ber.ClassContext, ber.TypeConstructed, berFilterTagEquality, nil, "equalityMatch")
	eq.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, attr, "attributeDesc"))
	eq.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(value), "assertionValue"))
	return eq
}
