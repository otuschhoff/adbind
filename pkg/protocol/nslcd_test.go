package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"strings"
	"testing"
)

func TestNSLCDPinnedNetworkOrderGrammar(t *testing.T) {
	vectors := []struct {
		wire, command, name, proto, address string
		id                                  uint32
	}{
		{"000000020008000100000005616c696365", "PASSWD_BYNAME", "alice", "", "", 0},
		{"000000020008000200004e21", "PASSWD_BYUID", "", "", "", 20001},
		{"000000020004000600000005616c696365", "GROUP_BYMEMBER", "alice", "", "", 0},
		{"00000002000b000100000005687474707300000003746370", "SERVICE_BYNAME", "https", "tcp", "", 0},
		{"00000002000b0002000001bb00000000", "SERVICE_BYNUMBER", "", "", "", 443},
		{"00000002000500020000000200000004c000020a", "HOST_BYADDR", "", "", "192.0.2.10", 0},
		{"00000002000700020000000200000004c0000200", "NETWORK_BYADDR", "", "", "192.0.2.0", 0},
		{"00000002000500020000000a0000001020010db8000000000000000000000010", "HOST_BYADDR", "", "", "2001:db8::10", 0},
		{"0000000200080008", "PASSWD_ALL", "", "", "", 0},
	}
	for _, profile := range NSLCDProfiles() {
		for _, vector := range vectors {
			data, err := hex.DecodeString(vector.wire)
			if err != nil {
				t.Fatal(err)
			}
			reader := bytes.NewReader(append(data, 0xab))
			request, err := profile.ReadRequest(reader)
			if err != nil {
				t.Fatal(profile.ID(), vector.command, err)
			}
			command, _ := profile.Command(request.Action)
			if command != vector.command || request.Name != vector.name || request.Protocol != vector.proto || request.ID != vector.id ||
				vector.address != "" && request.Address.String() != vector.address || reader.Len() != 1 {
				t.Fatalf("%s: %#v command=%s unread=%d", profile.ID(), request, command, reader.Len())
			}
			request.Clear()
			if *request != (NSLCDRequest{}) {
				t.Fatal("clear retained request")
			}
		}
	}
	profiles := NSLCDProfiles()
	profiles[0] = NSLCDProfile{}
	if _, err := NSLCDProfileByID("ubuntu2204-amd64"); err != nil {
		t.Fatal("profile catalogue aliases returned copy")
	}
	for _, id := range []string{"", "auto", "rocky9-amd64", "leap16-amd64", "fedora44-amd64"} {
		if _, err := NSLCDProfileByID(id); err == nil {
			t.Fatal("unqualified tuple accepted", id)
		}
	}
}

func TestNSLCDRejectsMalformedAndDoesNotReadSecrets(t *testing.T) {
	profile, _ := NSLCDProfileByID("debian12-amd64")
	for _, wire := range []string{
		"", "00000002", "0200000001000800", "0000000300080008",
		"0000000200080001ffffffff", "000000020008000100000401",
		"000000020008000100000000", "0000000200080001000000026100",
		"000000020008000100000001ff", "0000000200080001000000010a",
		"00000002000800010000000561", "00000002000500020000000200000010",
		"00000002000500020000000300000004", "00000002000500020000000a00000004",
		"00000002000700020000000a0000001020010db8000000000000000000000010",
		"00000002000b00020001000000000000",
	} {
		data, _ := hex.DecodeString(wire)
		if _, err := profile.ReadRequest(bytes.NewReader(data)); err == nil {
			t.Fatal("malformed request accepted", wire)
		}
	}
	for _, action := range []string{"00010001", "000c0001", "000c0008", "000d0001", "00060008", "deadbeef"} {
		data, _ := hex.DecodeString("00000002" + action)
		reader := io.MultiReader(bytes.NewReader(data), forbiddenNSLCDBody{t})
		request, err := profile.ReadRequest(reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, known := profile.Command(request.Action); known {
			t.Fatal("secret/control/unselected action became public")
		}
	}
	if _, err := (NSLCDProfile{}).ReadRequest(strings.NewReader("")); err == nil {
		t.Fatal("zero profile accepted")
	}
}

type forbiddenNSLCDBody struct{ t *testing.T }

func (r forbiddenNSLCDBody) Read([]byte) (int, error) {
	r.t.Fatal("read unsupported secret body")
	return 0, io.EOF
}

func FuzzNSLCDRequest(f *testing.F) {
	for _, seed := range []string{"0000000200080008", "000000020008000100000005616c696365", "00000002000500020000000200000004c000020a", "00000002000d0001"} {
		data, _ := hex.DecodeString(seed)
		f.Add(data)
	}
	profile, _ := NSLCDProfileByID("debian12-amd64")
	f.Fuzz(func(t *testing.T, data []byte) {
		request, err := profile.ReadRequest(bytes.NewReader(data))
		if err == nil {
			if err := request.Validate(); err != nil {
				t.Fatal(err)
			}
			request.Clear()
		}
	})
}

func TestNSLCDTextInvalidUTF8AndAddressWrapping(t *testing.T) {
	profile := NSLCDProfiles()[0]

	// Invalid UTF-8 bytes in PASSWD_BYNAME must be rejected cleanly.
	var invalidUTF8 bytes.Buffer
	_ = binary.Write(&invalidUTF8, binary.BigEndian, uint32(NSLCDVersion))
	_ = binary.Write(&invalidUTF8, binary.BigEndian, uint32(nslcdActionPasswdByName))
	_ = binary.Write(&invalidUTF8, binary.BigEndian, uint32(2))
	invalidUTF8.Write([]byte{0xff, 0xfe})
	if _, err := profile.ReadRequest(&invalidUTF8); err == nil {
		t.Fatal("ReadRequest accepted invalid UTF-8 string")
	}

	// Empty protocol string in SERVICE_BYNAME is valid (wildcard protocol).
	var emptyProto bytes.Buffer
	_ = binary.Write(&emptyProto, binary.BigEndian, uint32(NSLCDVersion))
	_ = binary.Write(&emptyProto, binary.BigEndian, uint32(nslcdActionServiceByName))
	_ = binary.Write(&emptyProto, binary.BigEndian, uint32(4))
	emptyProto.WriteString("http")
	_ = binary.Write(&emptyProto, binary.BigEndian, uint32(0))
	req, err := profile.ReadRequest(&emptyProto)
	if err != nil || req.Name != "http" || req.Protocol != "" {
		t.Fatalf("SERVICE_BYNAME with empty protocol = (%+v, %v), want Name=http Protocol=\"\"", req, err)
	}

	// Malformed address family must fail without double "nslcd request:" wrapping.
	var badAddr bytes.Buffer
	_ = binary.Write(&badAddr, binary.BigEndian, uint32(NSLCDVersion))
	_ = binary.Write(&badAddr, binary.BigEndian, uint32(nslcdActionHostByAddr))
	_ = binary.Write(&badAddr, binary.BigEndian, uint32(99))
	_ = binary.Write(&badAddr, binary.BigEndian, uint32(4))
	_, addrErr := profile.ReadRequest(&badAddr)
	if addrErr == nil || strings.Count(addrErr.Error(), "nslcd request:") != 1 {
		t.Fatalf("HOST_BYADDR bad family err = %v, want single nslcd request prefix", addrErr)
	}
}
