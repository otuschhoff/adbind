// Package dnsrecord encodes and decodes Active Directory [MS-DNSP] dnsRecord
// binary attribute values without external LDAP or ASN.1 dependencies.
package dnsrecord

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
)

// RecordType identifies the DNS resource record type in an AD dnsRecord value.
type RecordType uint16

// Supported [MS-DNSP] DNS record types.
const (
	TypeZero  RecordType = 0  // Tombstone (DNS_TYPE_ZERO)
	TypeA     RecordType = 1  // IPv4 address
	TypeNS    RecordType = 2  // Name server
	TypeCNAME RecordType = 5  // Canonical name
	TypeSOA   RecordType = 6  // Start of authority
	TypePTR   RecordType = 12 // Pointer
	TypeMX    RecordType = 15 // Mail exchange
	TypeTXT   RecordType = 16 // Text strings
	TypeAAAA  RecordType = 28 // IPv6 address
	TypeSRV   RecordType = 33 // Service locator
)

// Standard [MS-DNSP] dnsRecord header constants.
const (
	DefaultVersion uint8 = 0x05
	RankZone       uint8 = 0xF0

	headerSize         = 24
	ipv4ByteLen        = 4
	ipv6ByteLen        = 16
	tombstoneByteLen   = 8
	mxHeaderLen        = 2
	srvHeaderLen       = 6
	soaFixedHeaderLen  = 20
	countNameHeaderLen = 2
	countNameMinLen    = 3
	maxDNSLabelLen     = 63
	maxDNSWireNameLen  = 255
	maxTXTStringLen    = 255
)

// ErrMalformed indicates an invalid or truncated [MS-DNSP] dnsRecord payload.
var ErrMalformed = errors.New("malformed dnsRecord")

// String returns the mnemonic name of t, or TYPE<n> for unknown types.
func (t RecordType) String() string {
	switch t {
	case TypeZero:
		return "ZERO"
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeCNAME:
		return "CNAME"
	case TypeSOA:
		return "SOA"
	case TypePTR:
		return "PTR"
	case TypeMX:
		return "MX"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	case TypeSRV:
		return "SRV"
	default:
		return fmt.Sprintf("TYPE%d", uint16(t))
	}
}

// MXData holds the RDATA fields of an MX record.
type MXData struct {
	Preference uint16
	Exchange   string
}

// SRVData holds the RDATA fields of an SRV record.
type SRVData struct {
	Priority uint16
	Weight   uint16
	Port     uint16
	Target   string
}

// SOAData holds the RDATA fields of an SOA record.
type SOAData struct {
	Serial           uint32
	Refresh          uint32
	Retry            uint32
	Expire           uint32
	MinimumTTL       uint32
	PrimaryServer    string
	ResponsibleParty string
}

// Record represents a decoded Active Directory [MS-DNSP] dnsRecord value.
//
// Header fields map directly to the 24-byte dnsRecord prefix:
//   - Version defaults to [DefaultVersion] (5) when zero during [Encode].
//   - TTLSeconds is stored on the wire in big-endian byte order per [MS-DNSP].
//   - TimeStamp is hours since 1601-01-01 00:00:00 UTC (0 for static records).
//
// Type-specific fields:
//   - TypeA / TypeAAAA: Addr
//   - TypeNS / TypeCNAME / TypePTR: Target
//   - TypeTXT: TXT
//   - TypeMX: MX
//   - TypeSRV: SRV
//   - TypeSOA: SOA
//   - TypeZero: EntombedTime (Windows FILETIME, 100ns ticks since 1601-01-01)
//   - Other types: RawData
type Record struct {
	Type         RecordType
	Version      uint8
	Rank         uint8
	Flags        uint16
	Serial       uint32
	TTLSeconds   uint32
	Reserved     uint32
	TimeStamp    uint32
	Addr         netip.Addr
	Target       string
	TXT          []string
	MX           *MXData
	SRV          *SRVData
	SOA          *SOAData
	EntombedTime uint64
	RawData      []byte
}

// Decode parses a raw [MS-DNSP] dnsRecord binary attribute value.
func Decode(raw []byte) (Record, error) {
	if len(raw) < headerSize {
		return Record{}, fmt.Errorf("%w: record shorter than %d-byte header (%d bytes)", ErrMalformed, headerSize, len(raw))
	}
	dataLen := int(binary.LittleEndian.Uint16(raw[0:2]))
	if headerSize+dataLen != len(raw) {
		return Record{}, fmt.Errorf("%w: data length %d does not match payload size %d", ErrMalformed, dataLen, len(raw)-headerSize)
	}
	rec := Record{
		Type:       RecordType(binary.LittleEndian.Uint16(raw[2:4])),
		Version:    raw[4],
		Rank:       raw[5],
		Flags:      binary.LittleEndian.Uint16(raw[6:8]),
		Serial:     binary.LittleEndian.Uint32(raw[8:12]),
		TTLSeconds: binary.BigEndian.Uint32(raw[12:16]),
		Reserved:   binary.LittleEndian.Uint32(raw[16:20]),
		TimeStamp:  binary.LittleEndian.Uint32(raw[20:24]),
	}
	payload := raw[headerSize:]
	if err := decodeRDATA(&rec, payload); err != nil {
		return Record{}, err
	}
	return rec, nil
}

// Encode serializes rec into the [MS-DNSP] dnsRecord binary wire format.
// If rec.Version is 0, [DefaultVersion] (5) is written.
func Encode(rec Record) ([]byte, error) {
	payload, err := encodeRDATA(rec)
	if err != nil {
		return nil, err
	}
	if len(payload) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: rdata length %d exceeds uint16", ErrMalformed, len(payload))
	}
	version := rec.Version
	if version == 0 {
		version = DefaultVersion
	}
	out := make([]byte, headerSize+len(payload))
	binary.LittleEndian.PutUint16(out[0:2], uint16(len(payload))) //nolint:gosec // Bounded by math.MaxUint16 above.
	binary.LittleEndian.PutUint16(out[2:4], uint16(rec.Type))
	out[4] = version
	out[5] = rec.Rank
	binary.LittleEndian.PutUint16(out[6:8], rec.Flags)
	binary.LittleEndian.PutUint32(out[8:12], rec.Serial)
	binary.BigEndian.PutUint32(out[12:16], rec.TTLSeconds)
	binary.LittleEndian.PutUint32(out[16:20], rec.Reserved)
	binary.LittleEndian.PutUint32(out[20:24], rec.TimeStamp)
	copy(out[headerSize:], payload)
	return out, nil
}

// EncodeCountName encodes a DNS name into the [MS-DNSP] DNS_COUNT_NAME format:
// [length uint8][labelCount uint8][wire-format labels...][0x00].
func EncodeCountName(name string) ([]byte, error) {
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" {
		return []byte{1, 0, 0}, nil
	}
	labels := strings.Split(trimmed, ".")
	wireLen := 1 // terminating zero byte
	for _, label := range labels {
		if label == "" || len(label) > maxDNSLabelLen {
			return nil, fmt.Errorf("%w: invalid DNS label %q in %q", ErrMalformed, label, name)
		}
		wireLen += 1 + len(label)
	}
	if wireLen > maxDNSWireNameLen || len(labels) > math.MaxUint8 {
		return nil, fmt.Errorf("%w: DNS name %q exceeds wire length limit", ErrMalformed, name)
	}
	out := make([]byte, 0, countNameHeaderLen+wireLen)
	out = append(out, uint8(wireLen), uint8(len(labels))) //nolint:gosec // Bounded by maxDNSWireNameLen and math.MaxUint8 above.
	for _, label := range labels {
		out = append(out, uint8(len(label))) //nolint:gosec // Bounded by maxDNSLabelLen (63) above.
		out = append(out, label...)
	}
	out = append(out, 0)
	return out, nil
}

// DecodeCountName decodes one [MS-DNSP] DNS_COUNT_NAME from raw and returns
// the dotted name (without a trailing root dot, or "." for the root), the
// number of bytes consumed, and any parse error.
func DecodeCountName(raw []byte) (string, int, error) {
	if len(raw) < countNameMinLen {
		return "", 0, fmt.Errorf("%w: DNS_COUNT_NAME too short (%d bytes)", ErrMalformed, len(raw))
	}
	wireLen := int(raw[0])
	labelCount := int(raw[1])
	total := countNameHeaderLen + wireLen
	if wireLen == 0 || len(raw) < total {
		return "", 0, fmt.Errorf("%w: DNS_COUNT_NAME truncated (need %d, have %d)", ErrMalformed, total, len(raw))
	}
	name, err := decodeWireLabels(raw[countNameHeaderLen:total], labelCount)
	if err != nil {
		return "", 0, err
	}
	return name, total, nil
}

func decodeWireLabels(wire []byte, expectedLabels int) (string, error) {
	var b strings.Builder
	if len(wire) > 1 {
		b.Grow(len(wire) - 1)
	}
	count := 0
	for pos := 0; pos < len(wire); {
		n := int(wire[pos])
		pos++
		if n == 0 {
			return finalizeWireLabels(&b, pos, len(wire), count, expectedLabels)
		}
		if n > maxDNSLabelLen || pos+n > len(wire) {
			return "", fmt.Errorf("%w: invalid DNS_COUNT_NAME label length %d", ErrMalformed, n)
		}
		if count > 0 {
			b.WriteByte('.')
		}
		b.Write(wire[pos : pos+n])
		count++
		pos += n
	}
	return "", fmt.Errorf("%w: DNS_COUNT_NAME missing terminating zero label", ErrMalformed)
}

func finalizeWireLabels(b *strings.Builder, pos, wireLen, count, expectedLabels int) (string, error) {
	if pos != wireLen {
		return "", fmt.Errorf("%w: trailing bytes after DNS_COUNT_NAME root label", ErrMalformed)
	}
	if count != expectedLabels {
		return "", fmt.Errorf("%w: DNS_COUNT_NAME label count %d != header %d", ErrMalformed, count, expectedLabels)
	}
	if count == 0 {
		return ".", nil
	}
	return b.String(), nil
}

func decodeRDATA(rec *Record, payload []byte) error {
	switch rec.Type {
	case TypeZero:
		if len(payload) != tombstoneByteLen {
			return fmt.Errorf("%w: tombstone rdata must be %d bytes, got %d", ErrMalformed, tombstoneByteLen, len(payload))
		}
		rec.EntombedTime = binary.LittleEndian.Uint64(payload)
		return nil
	case TypeA:
		return decodeAddrRDATA(rec, payload, ipv4ByteLen)
	case TypeAAAA:
		return decodeAddrRDATA(rec, payload, ipv6ByteLen)
	case TypeNS, TypeCNAME, TypePTR:
		name, consumed, err := DecodeCountName(payload)
		if err != nil {
			return fmt.Errorf("%s target name: %w", rec.Type, err)
		}
		if consumed != len(payload) {
			return fmt.Errorf("%w: %s target has %d trailing bytes", ErrMalformed, rec.Type, len(payload)-consumed)
		}
		rec.Target = name
		return nil
	case TypeMX:
		return decodeMXRDATA(rec, payload)
	case TypeSRV:
		return decodeSRVRDATA(rec, payload)
	case TypeTXT:
		return decodeTXTRDATA(rec, payload)
	case TypeSOA:
		return decodeSOARDATA(rec, payload)
	default:
		rec.RawData = slices.Clone(payload)
		return nil
	}
}

func decodeAddrRDATA(rec *Record, payload []byte, wantLen int) error {
	if len(payload) != wantLen {
		return fmt.Errorf("%w: %s rdata must be %d bytes, got %d", ErrMalformed, rec.Type, wantLen, len(payload))
	}
	addr, ok := netip.AddrFromSlice(payload)
	if !ok {
		return fmt.Errorf("%w: invalid %s address", ErrMalformed, rec.Type)
	}
	rec.Addr = addr
	return nil
}

func decodeMXRDATA(rec *Record, payload []byte) error {
	if len(payload) < mxHeaderLen+countNameMinLen {
		return fmt.Errorf("%w: MX rdata too short (%d bytes)", ErrMalformed, len(payload))
	}
	exchange, consumed, err := DecodeCountName(payload[mxHeaderLen:])
	if err != nil {
		return fmt.Errorf("MX exchange: %w", err)
	}
	if mxHeaderLen+consumed != len(payload) {
		return fmt.Errorf("%w: MX rdata has %d trailing bytes", ErrMalformed, len(payload)-mxHeaderLen-consumed)
	}
	rec.MX = &MXData{
		Preference: binary.BigEndian.Uint16(payload[0:2]),
		Exchange:   exchange,
	}
	return nil
}

func decodeSRVRDATA(rec *Record, payload []byte) error {
	if len(payload) < srvHeaderLen+countNameMinLen {
		return fmt.Errorf("%w: SRV rdata too short (%d bytes)", ErrMalformed, len(payload))
	}
	target, consumed, err := DecodeCountName(payload[srvHeaderLen:])
	if err != nil {
		return fmt.Errorf("SRV target: %w", err)
	}
	if srvHeaderLen+consumed != len(payload) {
		return fmt.Errorf("%w: SRV rdata has %d trailing bytes", ErrMalformed, len(payload)-srvHeaderLen-consumed)
	}
	rec.SRV = &SRVData{
		Priority: binary.BigEndian.Uint16(payload[0:2]),
		Weight:   binary.BigEndian.Uint16(payload[2:4]),
		Port:     binary.BigEndian.Uint16(payload[4:6]),
		Target:   target,
	}
	return nil
}

func decodeTXTRDATA(rec *Record, payload []byte) error {
	var stringsOut []string
	for pos := 0; pos < len(payload); {
		n := int(payload[pos])
		pos++
		if pos+n > len(payload) {
			return fmt.Errorf("%w: truncated TXT string of length %d", ErrMalformed, n)
		}
		stringsOut = append(stringsOut, string(payload[pos:pos+n]))
		pos += n
	}
	rec.TXT = stringsOut
	return nil
}

func decodeSOARDATA(rec *Record, payload []byte) error {
	if len(payload) < soaFixedHeaderLen+countNameMinLen+countNameMinLen {
		return fmt.Errorf("%w: SOA rdata too short (%d bytes)", ErrMalformed, len(payload))
	}
	primary, n1, err := DecodeCountName(payload[soaFixedHeaderLen:])
	if err != nil {
		return fmt.Errorf("SOA primary server: %w", err)
	}
	resp, n2, err := DecodeCountName(payload[soaFixedHeaderLen+n1:])
	if err != nil {
		return fmt.Errorf("SOA responsible party: %w", err)
	}
	if soaFixedHeaderLen+n1+n2 != len(payload) {
		return fmt.Errorf("%w: SOA rdata has %d trailing bytes", ErrMalformed, len(payload)-soaFixedHeaderLen-n1-n2)
	}
	rec.SOA = &SOAData{
		Serial:           binary.BigEndian.Uint32(payload[0:4]),
		Refresh:          binary.BigEndian.Uint32(payload[4:8]),
		Retry:            binary.BigEndian.Uint32(payload[8:12]),
		Expire:           binary.BigEndian.Uint32(payload[12:16]),
		MinimumTTL:       binary.BigEndian.Uint32(payload[16:20]),
		PrimaryServer:    primary,
		ResponsibleParty: resp,
	}
	return nil
}

func encodeRDATA(rec Record) ([]byte, error) {
	switch rec.Type {
	case TypeZero:
		buf := make([]byte, tombstoneByteLen)
		binary.LittleEndian.PutUint64(buf, rec.EntombedTime)
		return buf, nil
	case TypeA:
		if !rec.Addr.Is4() {
			return nil, fmt.Errorf("%w: A record requires an IPv4 address", ErrMalformed)
		}
		b := rec.Addr.As4()
		return b[:], nil
	case TypeAAAA:
		if !rec.Addr.Is6() || rec.Addr.Is4In6() {
			return nil, fmt.Errorf("%w: AAAA record requires an IPv6 address", ErrMalformed)
		}
		b := rec.Addr.As16()
		return b[:], nil
	case TypeNS, TypeCNAME, TypePTR:
		return EncodeCountName(rec.Target)
	case TypeMX:
		return encodeMXRDATA(rec.MX)
	case TypeSRV:
		return encodeSRVRDATA(rec.SRV)
	case TypeTXT:
		return encodeTXTRDATA(rec.TXT)
	case TypeSOA:
		return encodeSOARDATA(rec.SOA)
	default:
		return slices.Clone(rec.RawData), nil
	}
}

func encodeMXRDATA(mx *MXData) ([]byte, error) {
	if mx == nil {
		return nil, fmt.Errorf("%w: MX record requires MX data", ErrMalformed)
	}
	name, err := EncodeCountName(mx.Exchange)
	if err != nil {
		return nil, err
	}
	out := make([]byte, mxHeaderLen+len(name))
	binary.BigEndian.PutUint16(out[0:2], mx.Preference)
	copy(out[mxHeaderLen:], name)
	return out, nil
}

func encodeSRVRDATA(srv *SRVData) ([]byte, error) {
	if srv == nil {
		return nil, fmt.Errorf("%w: SRV record requires SRV data", ErrMalformed)
	}
	name, err := EncodeCountName(srv.Target)
	if err != nil {
		return nil, err
	}
	out := make([]byte, srvHeaderLen+len(name))
	binary.BigEndian.PutUint16(out[0:2], srv.Priority)
	binary.BigEndian.PutUint16(out[2:4], srv.Weight)
	binary.BigEndian.PutUint16(out[4:6], srv.Port)
	copy(out[srvHeaderLen:], name)
	return out, nil
}

func encodeTXTRDATA(items []string) ([]byte, error) {
	total := 0
	for _, s := range items {
		if len(s) > maxTXTStringLen {
			return nil, fmt.Errorf("%w: TXT string length %d exceeds %d", ErrMalformed, len(s), maxTXTStringLen)
		}
		total += 1 + len(s)
	}
	out := make([]byte, 0, total)
	for _, s := range items {
		out = append(out, uint8(len(s))) //nolint:gosec // Bounded by maxTXTStringLen (255) above.
		out = append(out, s...)
	}
	return out, nil
}

func encodeSOARDATA(soa *SOAData) ([]byte, error) {
	if soa == nil {
		return nil, fmt.Errorf("%w: SOA record requires SOA data", ErrMalformed)
	}
	primary, err := EncodeCountName(soa.PrimaryServer)
	if err != nil {
		return nil, err
	}
	resp, err := EncodeCountName(soa.ResponsibleParty)
	if err != nil {
		return nil, err
	}
	out := make([]byte, soaFixedHeaderLen+len(primary)+len(resp))
	binary.BigEndian.PutUint32(out[0:4], soa.Serial)
	binary.BigEndian.PutUint32(out[4:8], soa.Refresh)
	binary.BigEndian.PutUint32(out[8:12], soa.Retry)
	binary.BigEndian.PutUint32(out[12:16], soa.Expire)
	binary.BigEndian.PutUint32(out[16:20], soa.MinimumTTL)
	copy(out[soaFixedHeaderLen:], primary)
	copy(out[soaFixedHeaderLen+len(primary):], resp)
	return out, nil
}
