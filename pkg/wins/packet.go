package wins

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	typeNB                    dnsmessage.Type = 0x20
	typeNBSTAT                dnsmessage.Type = 0x21
	baseNameBytes                             = 15
	headerBytes                               = 12
	dnsQuestionFooterBytes                    = 4  // QTYPE(uint16) + QCLASS(uint16)
	dnsRRHeaderBytes                          = 10 // TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2)
	dnsRRLengthOffset                         = 8
	addressRecordBytes                        = 6
	nodeNameBytes                             = 18
	nodeStatisticsBytes                       = 46
	nbnsEncodedNameBytes                      = 33
	nbnsNibbleMask            byte            = 0x0f
	nbnsSuffixServer          byte            = 0x20
	nbnsLabelPointerMask                      = 0xc0
	nbnsMaxLabelLen                           = 63
	nbnsFlagResponse          uint16          = 0x8000
	nbnsFlagOpcodeMask        uint16          = 0x7800
	nbnsFlagTruncated         uint16          = 0x0200
	nbnsFlagReserved          uint16          = 0x0070
	nbnsAddrFlagsReserved     uint16          = 0x1fff
	nbnsNodeNameFlagsReserved uint16          = 0x01ff
	nbnsNodeNameFlagGroup     uint16          = 0x8000
)

// ValidateName checks that a NetBIOS query name fits the wire format.
func ValidateName(name string) error {
	if len(name) == 0 || len(name) > baseNameBytes || strings.TrimSpace(name) != name || name == "*" {
		return ErrInvalid
	}
	for i := range len(name) {
		value := name[i]
		if value < ' ' || value > '~' {
			return ErrInvalid
		}
	}
	return nil
}

func question(name string, kind dnsmessage.Type) (dnsmessage.Question, error) {
	var raw [baseNameBytes + 1]byte
	if kind == typeNBSTAT {
		raw[0] = '*'
	} else {
		if err := ValidateName(name); err != nil {
			return dnsmessage.Question{}, err
		}
		for index := range baseNameBytes {
			raw[index] = ' '
		}
		copy(raw[:baseNameBytes], strings.ToUpper(name))
		raw[baseNameBytes] = nbnsSuffixServer
	}
	var encoded [nbnsEncodedNameBytes]byte
	for index, value := range raw {
		encoded[2*index], encoded[2*index+1] = 'A'+value>>4, 'A'+value&nbnsNibbleMask
	}
	encoded[nbnsEncodedNameBytes-1] = '.'
	field, err := dnsmessage.NewName(string(encoded[:]))
	if err != nil {
		return dnsmessage.Question{}, fmt.Errorf("encode WINS question name: %w", err)
	}
	return dnsmessage.Question{Name: field, Type: kind, Class: dnsmessage.ClassINET}, nil
}

func request(id uint16, query dnsmessage.Question) ([]byte, error) {
	const initialRequestCap = 64
	builder := dnsmessage.NewBuilder(make([]byte, 0, initialRequestCap), dnsmessage.Header{ID: id, RecursionDesired: query.Type == typeNB})
	if err := builder.StartQuestions(); err != nil {
		return nil, fmt.Errorf("start WINS question section: %w", err)
	}
	if err := builder.Question(query); err != nil {
		return nil, fmt.Errorf("append WINS question: %w", err)
	}
	data, err := builder.Finish()
	if err != nil {
		return nil, fmt.Errorf("finish WINS request: %w", err)
	}
	return data, nil
}

// DNS parsing owns decompression. This only measures the consumed wire bytes,
// since Parser intentionally permits trailing bytes after its declared sections.
func nameEnd(packet []byte, start int) (int, error) {
	for offset := start; offset < len(packet); {
		length := int(packet[offset])
		switch {
		case length == 0:
			return offset + 1, nil
		case length&nbnsLabelPointerMask == nbnsLabelPointerMask:
			if offset+2 > len(packet) {
				return 0, ErrMalformed
			}
			return offset + 2, nil
		case length > nbnsMaxLabelLen || offset+1+length > len(packet):
			return 0, ErrMalformed
		default:
			offset += 1 + length
		}
	}
	return 0, ErrMalformed
}

func exactLength(packet []byte, questions, answers int) bool {
	offset := headerBytes
	for index := range questions + answers {
		end, err := nameEnd(packet, offset)
		if err != nil {
			return false
		}
		offset = end
		if index < questions {
			offset += dnsQuestionFooterBytes
		} else {
			if offset+dnsRRHeaderBytes > len(packet) {
				return false
			}
			offset += dnsRRHeaderBytes + int(binary.BigEndian.Uint16(packet[offset+dnsRRLengthOffset:]))
		}
		if offset > len(packet) {
			return false
		}
	}
	return offset == len(packet)
}

func response(packet []byte, id uint16, query dnsmessage.Question) ([]byte, error) {
	if len(packet) > MaxPacket {
		return nil, ErrTooLarge
	}
	if len(packet) < headerBytes {
		return nil, ErrMalformed
	}
	flags := binary.BigEndian.Uint16(packet[2:])
	questions, answers := int(binary.BigEndian.Uint16(packet[4:])), int(binary.BigEndian.Uint16(packet[6:]))
	if binary.BigEndian.Uint16(packet) != id || flags&nbnsFlagResponse == 0 || flags&nbnsFlagOpcodeMask != 0 || flags&nbnsFlagReserved != 0 ||
		questions > 1 || answers > 1 || binary.BigEndian.Uint32(packet[8:]) != 0 {
		return nil, ErrMalformed
	}
	if flags&nbnsFlagTruncated != 0 {
		return nil, ErrTooLarge
	}
	if !exactLength(packet, questions, answers) {
		return nil, ErrMalformed
	}
	return readResponseRecord(packet, query, answers)
}

func readResponseRecord(packet []byte, query dnsmessage.Question, answers int) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(packet)
	if err != nil {
		return nil, ErrMalformed
	}
	echoes, err := parser.AllQuestions()
	if err != nil {
		return nil, ErrMalformed
	}
	queryName := query.Name.String()
	for i := range echoes {
		echo := &echoes[i]
		if !strings.EqualFold(echo.Name.String(), queryName) || echo.Type != query.Type || echo.Class != query.Class {
			return nil, ErrMalformed
		}
	}
	if header.RCode != 0 {
		if answers != 0 {
			return nil, ErrMalformed
		}
		return nil, negativeResponseError(header)
	}
	if answers != 1 {
		return nil, ErrMalformed
	}
	field, err := parser.AnswerHeader()
	if err != nil || !strings.EqualFold(field.Name.String(), queryName) || field.Type != query.Type || field.Class != query.Class {
		return nil, ErrMalformed
	}
	payload, err := parser.UnknownResource()
	if err != nil {
		return nil, ErrMalformed
	}
	return payload.Data, nil
}

func negativeResponseError(header dnsmessage.Header) error {
	if header.RCode == dnsmessage.RCodeNameError {
		if !header.Authoritative {
			return ErrMalformed
		}
		return ErrNotFound
	}
	if header.RCode == dnsmessage.RCodeRefused {
		return ErrDenied
	}
	return fmt.Errorf("%w: NBNS result code %d", ErrUnavailable, header.RCode)
}

func addresses(data []byte) ([]netip.Addr, error) {
	if len(data) == 0 || len(data)%addressRecordBytes != 0 {
		return nil, ErrMalformed
	}
	result := make([]netip.Addr, 0, min(len(data)/addressRecordBytes, MaxAddresses))
	for offset := 0; offset < len(data); offset += addressRecordBytes {
		if binary.BigEndian.Uint16(data[offset:])&nbnsAddrFlagsReserved != 0 {
			return nil, ErrMalformed
		}
		value := netip.AddrFrom4([4]byte(data[offset+2 : offset+addressRecordBytes]))
		if value.IsUnspecified() {
			continue
		}
		if !unicast(value) {
			return nil, ErrMalformed
		}
		if slices.Contains(result, value) {
			continue
		}
		if len(result) == MaxAddresses {
			return nil, ErrTooLarge
		}
		result = append(result, value)
	}
	if len(result) == 0 {
		return nil, ErrNotFound
	}
	return result, nil
}

func names(data []byte) ([]string, error) {
	if len(data) == 0 || data[0] == 0 {
		return nil, ErrMalformed
	}
	count := int(data[0])
	if count > MaxNames {
		return nil, ErrTooLarge
	}
	tableBytes := 1 + nodeNameBytes*count
	if len(data) < tableBytes || len(data) > tableBytes+nodeStatisticsBytes {
		return nil, ErrMalformed
	}
	result := make([]string, 0, count)
	for index := range count {
		record := data[1+nodeNameBytes*index : 1+nodeNameBytes*(index+1)]
		flags := binary.BigEndian.Uint16(record[baseNameBytes+1:])
		if flags&nbnsNodeNameFlagsReserved != 0 {
			return nil, ErrMalformed
		}
		if record[baseNameBytes] != nbnsSuffixServer || flags&nbnsNodeNameFlagGroup != 0 {
			continue
		}
		base := string(record[:baseNameBytes])
		if end := strings.IndexByte(base, 0); end >= 0 {
			base = base[:end]
		}
		base = strings.TrimRight(base, " ")
		if err := ValidateName(base); err != nil {
			return nil, ErrMalformed
		}
		// Preserve raw node-status table entries (including repeated names) to
		// match Samba libnss_wins WINS_BY_IP semantics.
		result = append(result, base)
	}
	return result, nil
}
