package netlogon

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
)

func cldapLDAPFixture(t testing.TB) []byte {
	t.Helper()
	// LDAPMessage(1, SearchResultEntry("", Netlogon=82-byte EX value)),
	// followed by LDAPMessage(1, SearchResultDone(success)).
	data, err := hex.DecodeString("306b020101646604003062306004084e65746c6f676f6e31540452" +
		hex.EncodeToString(cldapEXFixture(t)) + "300c02010165070a010004000400")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCLDAPRequestWireProfile(t *testing.T) {
	expected, err := hex.DecodeString("3033020101632e04000a01000a0100020100020105010100" +
		"a00fa30d04054e74566572040406000000300a04084e65746c6f676f6e")
	if err != nil {
		t.Fatal(err)
	}
	if actual := buildNetlogonRequest(1); !bytes.Equal(actual, expected) {
		t.Fatalf("request differs from independent LDAP/EX profile: got %x want %x", actual, expected)
	}
	search, err := ber.DecodePacketErr(cldapSearchRequestDER[:])
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{1, 127, 128, 255, 256, 32767, 32768, 0x7fffff, 0x800000, maxCLDAPMessageID} {
		msg := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
		msg.AppendChild(search)
		if got, want := buildNetlogonRequest(id), msg.Bytes(); !bytes.Equal(got, want) {
			t.Fatalf("buildNetlogonRequest(%d) = %x, want %x", id, got, want)
		}
	}
}

func TestCLDAPAllEXTruncations(t *testing.T) {
	full := cldapEXFixture(t)
	for end := 0; end < len(full); end++ {
		for _, spare := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/spare=%v", end, spare), func(t *testing.T) {
				data := bytes.Clone(full[:end])
				if spare {
					data = make([]byte, maxCLDAPDatagram)
					copy(data, full)
					data = data[:end]
				}
				response, err := parseNetlogonResponse(data)
				if err == nil || response != nil {
					t.Fatalf("truncated EX response succeeded: %+v %v", response, err)
				}
			})
		}
	}
}

func TestCLDAPEXMalformedNamesAndFields(t *testing.T) {
	for name, mutate := range map[string]func([]byte) []byte{
		"opcode":          func(b []byte) []byte { b[0] = 24; return b },
		"reserved":        func(b []byte) []byte { b[2] = 1; return b },
		"version":         func(b []byte) []byte { b[len(b)-8] = 13; return b },
		"token":           func(b []byte) []byte { b[len(b)-1] = 0; return b },
		"pointer-self":    func(b []byte) []byte { b[42] = 41; return b },
		"pointer-forward": func(b []byte) []byte { b[42] = 43; return b },
		"pointer-header":  func(b []byte) []byte { b[42] = 8; return b },
		"pointer-inside":  func(b []byte) []byte { b[42] = 25; return b },
		"pointer-outside": func(b []byte) []byte { b[41], b[42] = 0xff, 0xff; return b },
		"invalid-utf8":    func(b []byte) []byte { b[25] = 0xff; return b },
		"control":         func(b []byte) []byte { b[25] = '\n'; return b },
		"embedded-nul":    func(b []byte) []byte { b[25] = 0; return b },
		"cycle":           func(b []byte) []byte { b[24], b[25], b[26], b[27] = 1, 'a', 0xc0, 24; return b },
		"trailing-field":  func(b []byte) []byte { return append(append(b[:74:74], 0), b[74:]...) },
		"half-pointer":    func(b []byte) []byte { return append(b[:73:73], b[74:]...) },
		"optional-ip":     func(b []byte) []byte { return append(append(b[:74:74], make([]byte, 17)...), b[74:]...) },
	} {
		t.Run(name, func(t *testing.T) {
			response, err := parseNetlogonResponse(mutate(cldapEXFixture(t)))
			if err == nil || response != nil {
				t.Fatalf("malformed EX accepted: %+v %v", response, err)
			}
		})
	}
	for _, offset := range []int{24, 41, 43, 49, 58, 63, 64, 72} {
		for _, reserved := range []byte{0x40, 0x80} {
			data := cldapEXFixture(t)
			data[offset] = reserved
			if response, err := parseNetlogonResponse(data); err == nil || response != nil {
				t.Fatalf("reserved label tag %x at %d accepted", reserved, offset)
			}
		}
	}
	oversizedName := bytes.Clone(cldapEXFixture(t)[:24])
	for range 5 {
		oversizedName = append(oversizedName, 63)
		oversizedName = append(oversizedName, bytes.Repeat([]byte{'x'}, 63)...)
	}
	oversizedName = append(oversizedName, make([]byte, 8)...)
	oversizedName = append(oversizedName, cldapEXFixture(t)[74:]...)
	if response, err := parseNetlogonResponse(oversizedName); err == nil || response != nil {
		t.Fatal("decompressed name limit not enforced")
	}
}

func TestCLDAPEXValidProfilesAndUnicode(t *testing.T) {
	for _, opcode := range []byte{23, 25} {
		data := cldapEXFixture(t)
		data[0] = opcode
		response, err := parseNetlogonResponse(data)
		if err != nil || response.Flags != 0x3fd || response.CommandVersion != 5 ||
			response.NetbiosComputerName != "DC1" || hex.EncodeToString(response.DomainGUID[:]) != "00112233445566778899aabbccddeeff" {
			t.Fatalf("valid EX profile: response=%+v err=%v", response, err)
		}
	}
	data := cldapEXFixture(t)
	data = append(append(data[:64:64], []byte{4, 0xc3, 0x84, 'B', 'C', 0}...), data[72:]...)
	response, err := parseNetlogonResponse(data)
	if err != nil || response.ServerSite != "\u00c4BC" || response.ClientSite != "\u00c4BC" {
		t.Fatalf("UTF-8 site was not decoded: response=%+v err=%v", response, err)
	}
}

func TestCLDAPLDAPEnvelopeAndCompletion(t *testing.T) {
	for _, split := range []bool{false, true} {
		wire := cldapLDAPFixture(t)
		state := cldapResponse{id: 1}
		if split {
			if err := state.consume(wire[:109]); err != nil || state.complete {
				t.Fatalf("entry alone completed search: %v", err)
			}
			wire = wire[109:]
		}
		if err := state.consume(wire); err != nil || !state.complete || state.netlogon.ClientSite != "Site-A" {
			t.Fatalf("valid LDAP/EX response: %+v err=%v", state, err)
		}
	}
	for end := 0; end < len(cldapLDAPFixture(t)); end++ {
		for _, spare := range []bool{false, true} {
			state := cldapResponse{id: 1}
			full := cldapLDAPFixture(t)
			data := bytes.Clone(full[:end])
			if spare {
				data = make([]byte, maxCLDAPDatagram)
				copy(data, full)
				data = data[:end]
			}
			err := state.consume(data)
			if err == nil && state.complete {
				t.Fatalf("truncated LDAP search completed at %d spare=%v", end, spare)
			}
		}
	}
}

func TestCLDAPMalformedLDAPEnvelopes(t *testing.T) {
	for name, mutate := range map[string]func([]byte) []byte{
		"wrong-id":           func(b []byte) []byte { b[4] = 2; return b },
		"wrong-done-id":      func(b []byte) []byte { b[113] = 2; return b },
		"negative-id":        func(b []byte) []byte { b[4] = 0xff; return b },
		"wrong-operation":    func(b []byte) []byte { b[5] = 0x61; return b },
		"attribute-name":     func(b []byte) []byte { b[15] = 'X'; return b },
		"constructed-id":     func(b []byte) []byte { b[2] = 0x22; return b },
		"indefinite":         func(b []byte) []byte { b[1] = 0x80; return b },
		"wide-length":        func(b []byte) []byte { b[1] = 0xff; return b },
		"trailing":           func(b []byte) []byte { return append(b, 0) },
		"duplicate-entry":    func(b []byte) []byte { return append(append(bytes.Clone(b[:109]), b[:109]...), b[109:]...) },
		"duplicate-done":     func(b []byte) []byte { return append(b, b[109:]...) },
		"done-before-entry":  func(b []byte) []byte { return append(bytes.Clone(b[109:]), b[:109]...) },
		"done-without-entry": func(b []byte) []byte { return b[109:] },
	} {
		t.Run(name, func(t *testing.T) {
			state := cldapResponse{id: 1}
			if err := state.consume(mutate(cldapLDAPFixture(t))); err == nil {
				t.Fatal("malformed LDAP search accepted")
			}
		})
	}
	state := cldapResponse{id: 1}
	if err := state.consume(make([]byte, maxCLDAPDatagram+1)); !errors.Is(err, ErrCLDAPProtocol) {
		t.Fatalf("oversized datagram not rejected: %v", err)
	}
}

func TestCLDAPLegalLongFormBERLengths(t *testing.T) {
	fixture := cldapLDAPFixture(t)
	long := append([]byte{0x30, 0x84, 0, 0, 0, 0x6b}, fixture[2:]...)
	state := cldapResponse{id: 1}
	if err := state.consume(long); err != nil || !state.complete || state.netlogon.ClientSite != "Site-A" {
		t.Fatalf("legal long-form BER length rejected: response=%+v err=%v", state, err)
	}
}

func TestCLDAPSearchResultCodeBounds(t *testing.T) {
	for _, code := range []int64{-1, 0, 1, 49, 65535, 65536} {
		message := ber.NewSequence("")
		message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, ""))
		done := ber.Encode(ber.ClassApplication, ber.TypeConstructed, applicationSearchResultDone, nil, "")
		done.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
		done.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		done.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		message.AppendChild(done)
		state := cldapResponse{id: 1}
		err := state.consume(message.Bytes())
		var result *ResultError
		if code > 0 && code <= 65535 {
			if !errors.As(err, &result) || result.ResultCode != uint16(code) || result.Error() == "" {
				t.Fatalf("search result code lost: code=%d err=%v", code, err)
			}
		} else if !errors.Is(err, ErrCLDAPProtocol) {
			t.Fatalf("invalid result or success without entry accepted: code=%d err=%v", code, err)
		}
		if state.complete || state.netlogon != nil {
			t.Fatalf("failed search returned a response: code=%d state=%+v", code, state)
		}
	}
}

func TestCLDAPCompressionChainsAndHighOffsets(t *testing.T) {
	chain := cldapEXFixture(t)
	chain[48] = 41
	response, err := parseNetlogonResponse(chain)
	if err != nil || response.ComputerName != "dc1.example.invalid" {
		t.Fatalf("valid pointer chain rejected: %+v %v", response, err)
	}
	data := bytes.Clone(chain[:24])
	for index, length := range []byte{63, 63, 63, 40} {
		data = append(data, length)
		data = append(data, bytes.Repeat([]byte{byte('a' + index)}, int(length))...)
	}
	data = append(data, 0, 0xc0, 24, 3, 'd', 'c', '1', 0xc0, 24)
	data = append(data, cldapEXFixture(t)[49:72]...)
	siteOffset := len(data) - 8
	if siteOffset <= 255 {
		t.Fatal("control failed to exercise a two-byte compression offset")
	}
	if siteOffset > 0x3fff {
		t.Fatal("site offset exceeds compression pointer range")
	}
	data = binary.BigEndian.AppendUint16(data, 0xc000|uint16(siteOffset&0x3fff))
	data = append(data, cldapEXFixture(t)[74:]...)
	response, err = parseNetlogonResponse(data)
	if err != nil || response.ServerSite != "Site-A" || response.ClientSite != "Site-A" ||
		response.DnsDomainName != response.ForestName {
		t.Fatalf("valid high-offset pointer rejected: %+v %v", response, err)
	}
}

func FuzzCLDAPNetlogon(f *testing.F) {
	f.Add(cldapEXFixture(f))
	f.Add([]byte{0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, input []byte) {
		response, err := parseNetlogonResponse(input)
		if (err == nil) != (response != nil) {
			t.Fatal("inconsistent EX result/error")
		}
		spare := make([]byte, len(input), len(input)+32)
		copy(spare, input)
		other, otherErr := parseNetlogonResponse(spare)
		if fmt.Sprint(response, err) != fmt.Sprint(other, otherErr) {
			t.Fatal("EX result depends on backing capacity")
		}
	})
}

func FuzzCLDAPDatagram(f *testing.F) {
	f.Add(cldapLDAPFixture(f))
	f.Add([]byte{0x30, 0x80})
	f.Fuzz(func(t *testing.T, input []byte) {
		state := cldapResponse{id: 1}
		err := state.consume(input)
		if err == nil && state.complete && state.netlogon == nil {
			t.Fatal("search completed without netlogon")
		}
	})
}
