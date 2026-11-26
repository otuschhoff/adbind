package wins

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func answer(t testing.TB, packet []byte, data []byte, code dnsmessage.RCode, echo bool) []byte {
	t.Helper()
	var parser dnsmessage.Parser
	header, err := parser.Start(packet)
	if err != nil {
		t.Fatal(err)
	}
	query, err := parser.Question()
	if err != nil {
		t.Fatal(err)
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, Authoritative: true, RCode: code})
	builder.EnableCompression()
	if echo {
		if startQuestionsErr := builder.StartQuestions(); startQuestionsErr != nil {
			t.Fatal(startQuestionsErr)
		}
		if questionErr := builder.Question(query); questionErr != nil {
			t.Fatal(questionErr)
		}
	}
	if startAnswersErr := builder.StartAnswers(); startAnswersErr != nil {
		t.Fatal(startAnswersErr)
	}
	if code == 0 {
		if unknownResourceErr := builder.UnknownResource(dnsmessage.ResourceHeader{Name: query.Name, Type: query.Type, Class: dnsmessage.ClassINET, TTL: 30},
			dnsmessage.UnknownResource{Type: query.Type, Data: data}); unknownResourceErr != nil {
			t.Fatal(unknownResourceErr)
		}
	}
	result, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func addressData(values ...string) []byte {
	var result []byte
	for _, value := range values {
		address := netip.MustParseAddr(value).As4()
		result = append(result, 0, 0)
		result = append(result, address[:]...)
	}
	return result
}

func nodeData(selected byte) []byte {
	result := make([]byte, 1+int(selected)*18+46)
	result[0] = selected
	for index := range int(selected) {
		record := result[1+18*index : 1+18*(index+1)]
		copy(record, "MiXeD          ")
		record[15] = 0x20
		binary.BigEndian.PutUint16(record[16:], 0x0400)
	}
	return result
}

func TestNetBIOSQuestionsSeparateSuffixFromRecordType(t *testing.T) {
	for _, kind := range []dnsmessage.Type{typeNB, typeNBSTAT} {
		query, err := question("Server", kind)
		if err != nil {
			t.Fatal(err)
		}
		packet, err := request(0x1234, query)
		if err != nil || len(packet) != 50 || binary.BigEndian.Uint16(packet[:2]) != 0x1234 ||
			binary.BigEndian.Uint16(packet[46:]) != uint16(kind) || binary.BigEndian.Uint16(packet[48:]) != 1 || packet[12] != 32 || packet[45] != 0 {
			t.Fatal(packet, err)
		}
		var raw [16]byte
		for index := range raw {
			raw[index] = (packet[13+index*2]-'A')*16 + packet[14+index*2] - 'A'
		}
		expected := append([]byte("SERVER         "), 0x20)
		flags := uint16(0x0100)
		if kind == typeNBSTAT {
			expected = make([]byte, 16)
			expected[0] = '*'
			flags = 0
		}
		if !bytes.Equal(raw[:], expected) || binary.BigEndian.Uint16(packet[2:]) != flags {
			t.Fatal("question suffix/recursive flag/wildcard mismatch", raw, flags)
		}
	}
	for _, name := range []string{"", "*", "leading ", " trailing", strings.Repeat("a", 16), "bad\nname", "bad\tname", "caf\u00e9"} {
		if err := ValidateName(name); !errors.Is(err, ErrInvalid) {
			t.Fatal("ambiguous truncation, wildcard or OEM conversion accepted", name, err)
		}
	}
	for _, name := range []string{"Server", strings.Repeat("a", 15), "A B", "NAME#00", "A.B"} {
		if err := ValidateName(name); err != nil {
			t.Fatal("printable literal base refused", name, err)
		}
	}
}

func TestNetBIOSResponseBindingAndStrictPacketBounds(t *testing.T) {
	query, err := question("Server", typeNB)
	if err != nil {
		t.Fatal(err)
	}
	request, err := request(0x1234, query)
	if err != nil {
		t.Fatal(err)
	}
	for _, echo := range []bool{false, true} {
		packet := answer(t, request, addressData("192.0.2.7"), 0, echo)
		data, err := response(packet, 0x1234, query)
		if err != nil || !bytes.Equal(data, addressData("192.0.2.7")) {
			t.Fatal(data, err)
		}
	}
	packet := answer(t, request, addressData("192.0.2.7"), 0, true)
	for _, mode := range []string{"short", "wrong-id", "not-response", "opcode", "broadcast", "reserved", "truncated", "questions", "answers", "authority", "additional", "trailing", "bad-name", "wrong-type", "bad-length", "pointer-loop", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			bad := bytes.Clone(packet)
			want := ErrMalformed
			switch mode {
			case "short":
				bad = bad[:11]
			case "wrong-id":
				bad[0] ^= 1
			case "not-response":
				bad[2] &^= 0x80
			case "opcode":
				bad[2] |= 8
			case "broadcast":
				bad[3] |= 0x10
			case "reserved":
				bad[3] |= 0x40
			case "truncated":
				bad[2] |= 2
				want = ErrTooLarge
			case "questions":
				bad[5] = 2
			case "answers":
				bad[7] = 2
			case "authority":
				bad[9] = 1
			case "additional":
				bad[11] = 1
			case "trailing":
				bad = append(bad, 0)
			case "bad-name":
				bad[13] ^= 1
			case "wrong-type":
				bad[47] ^= 1
			case "bad-length":
				bad[len(bad)-8] = 0xff
			case "pointer-loop":
				bad[12], bad[13] = 0xc0, 12
			case "oversized":
				bad = make([]byte, MaxPacket+1)
				want = ErrTooLarge
			}
			if result, err := response(bad, 0x1234, query); !errors.Is(err, want) || result != nil {
				t.Fatal(mode, result, err, want)
			}
		})
	}
	for code, want := range map[dnsmessage.RCode]error{dnsmessage.RCodeNameError: ErrNotFound, dnsmessage.RCodeRefused: ErrDenied, dnsmessage.RCodeServerFailure: ErrUnavailable} {
		packet := answer(t, request, nil, code, false)
		if _, err := response(packet, 0x1234, query); !errors.Is(err, want) {
			t.Fatal(code, err)
		}
		packet[2] &^= 4
		if code == dnsmessage.RCodeNameError {
			if _, err := response(packet, 0x1234, query); !errors.Is(err, ErrMalformed) {
				t.Fatal("non-authoritative negative became absence", err)
			}
		}
	}
}

func TestNetBIOSAddressesAndNodeStatusSemantics(t *testing.T) {
	data := addressData("192.0.2.8", "0.0.0.0", "192.0.2.7", "192.0.2.8")
	result, err := addresses(data)
	if err != nil || len(result) != 2 || result[0].String() != "192.0.2.8" || result[1].String() != "192.0.2.7" {
		t.Fatal("zero/deduplication or source order changed", result, err)
	}
	if _, addressesErr := addresses(addressData("0.0.0.0")); !errors.Is(addressesErr, ErrNotFound) {
		t.Fatal(addressesErr)
	}
	for _, malformed := range [][]byte{nil, {0}, addressData("224.0.0.1"), addressData("255.255.255.255"), {0, 1, 192, 0, 2, 7}} {
		if _, malformedAddressErr := addresses(malformed); !errors.Is(malformedAddressErr, ErrMalformed) {
			t.Fatal("malformed NB result", malformedAddressErr)
		}
	}
	maximum := make([]string, MaxAddresses+1)
	for index := range maximum {
		maximum[index] = netip.AddrFrom4([4]byte{192, 0, 2, byte(index + 1)}).String()
	}
	if result, boundedAddressErr := addresses(addressData(maximum[:MaxAddresses]...)); boundedAddressErr != nil || len(result) != MaxAddresses {
		t.Fatal("exact address bound", result, boundedAddressErr)
	}
	if _, oversizedAddressErr := addresses(addressData(maximum...)); !errors.Is(oversizedAddressErr, ErrTooLarge) {
		t.Fatal(oversizedAddressErr)
	}
	table := nodeData(4)
	table[1+18+15] = 0
	binary.BigEndian.PutUint16(table[1+36+16:], 0x8400)
	selected, err := names(table)
	if err != nil || len(selected) != 2 || selected[0] != "MiXeD" || selected[1] != "MiXeD" {
		t.Fatal("node-status suffix/group/case/order/dedup changed", selected, err)
	}
	table = nodeData(1)
	table[16] = 0
	if names, err := names(table); err != nil || len(names) != 0 {
		t.Fatal("valid table without selected names is not failure", names, err)
	}
	for _, table := range [][]byte{nil, {0}, nodeData(1)[:18], append(nodeData(1), 0)} {
		if _, err := names(table); !errors.Is(err, ErrMalformed) {
			t.Fatal("partial/empty table accepted", err)
		}
	}
	if result, err := names(nodeData(MaxNames)); err != nil || len(result) != MaxNames {
		t.Fatal("exact node table bound", result, err)
	}
	if result, err := names(nodeData(1)[:19]); err != nil || len(result) != 1 {
		t.Fatal("original complete-name-table minimum incorrectly required unused statistics", result, err)
	}
	if _, err := names(nodeData(MaxNames + 1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
}

func FuzzNetBIOSResponse(f *testing.F) {
	query, err := question("Server", typeNB)
	if err != nil {
		f.Fatal(err)
	}
	packet, err := request(0x1234, query)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(answer(f, packet, addressData("192.0.2.7"), 0, true))
	f.Add([]byte{0xff})
	f.Fuzz(func(t *testing.T, packet []byte) {
		data, err := response(packet, 0x1234, query)
		if err == nil {
			if len(data) > MaxPacket {
				t.Fatal("unbounded NBNS payload")
			}
			_, _ = addresses(data)
		}
		_, _ = names(packet)
	})
}
