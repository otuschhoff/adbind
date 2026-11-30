package protocol

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
)

// TestExtractString tests the ExtractString function
func TestExtractString(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		expected string
	}{
		{
			name:     "Simple string with null terminator",
			input:    []byte("hello\x00world"),
			expected: "hello",
		},
		{
			name:     "String without null terminator",
			input:    []byte("hello"),
			expected: "hello",
		},
		{
			name:     "Empty byte array",
			input:    []byte{},
			expected: "",
		},
		{
			name:     "Only null byte",
			input:    []byte("\x00"),
			expected: "",
		},
		{
			name:     "String with multiple nulls",
			input:    []byte("test\x00\x00\x00"),
			expected: "test",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ExtractString(tt.input)
			if result != tt.expected {
				t.Errorf("ExtractString() = %q, want %q", result, tt.expected)
			}
		})
	}
}

// TestSetString tests the SetString function
func TestSetString(t *testing.T) {
	tests := []struct {
		name     string
		src      string
		destSize int
		checkPos int
		expected byte
	}{
		{
			name:     "Short string with null terminator",
			src:      "hello",
			destSize: 10,
			checkPos: 5,
			expected: 0,
		},
		{
			name:     "String fills entire destination",
			src:      "hello",
			destSize: 5,
			checkPos: 4,
			expected: 'o',
		},
		{
			name:     "Empty string",
			src:      "",
			destSize: 5,
			checkPos: 0,
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dest := make([]byte, tt.destSize)
			SetString(dest, tt.src)

			if dest[tt.checkPos] != tt.expected {
				t.Errorf("SetString() dest[%d] = %v, want %v", tt.checkPos, dest[tt.checkPos], tt.expected)
			}

			// Verify the string content
			if tt.src != "" {
				extractedLen := len(tt.src)
				if extractedLen > tt.destSize {
					extractedLen = tt.destSize
				}
				if string(dest[:extractedLen]) != tt.src[:extractedLen] {
					t.Errorf("SetString() content = %q, want %q", string(dest[:extractedLen]), tt.src[:extractedLen])
				}
			}
		})
	}
}

// TestParseRequest tests the ParseRequest function
func TestParseRequest(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{
			name:    "Insufficient data",
			data:    []byte{1, 2, 3},
			wantErr: true,
		},
		{
			name: "Valid minimal request",
			data: func() []byte {
				buf := bytes.NewBuffer(nil)
				// Length (4 bytes)
				buf.Write([]byte{0, 0, 0, 0})
				// Cmd (4 bytes)
				buf.Write([]byte{25, 0, 0, 0}) // WINBINDD_PING
				// OrigCmd (4 bytes)
				buf.Write([]byte{25, 0, 0, 0})
				// Pid (4 bytes)
				buf.Write([]byte{1, 0, 0, 0})
				// Flags (4 bytes)
				buf.Write([]byte{0, 0, 0, 0})
				// ExtraLen (4 bytes)
				buf.Write([]byte{0, 0, 0, 0})
				// Domain (256 bytes)
				buf.Write(make([]byte, 256))
				// Agent (256 bytes)
				buf.Write(make([]byte, 256))
				// AgentExtra (256 bytes)
				buf.Write(make([]byte, 256))
				// UID (4 bytes)
				buf.Write([]byte{0, 0, 0, 0})
				// GID (4 bytes)
				buf.Write([]byte{0, 0, 0, 0})
				// Data (1024 bytes)
				buf.Write(make([]byte, 1024))
				return buf.Bytes()
			}(),
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := ParseRequest(tt.data)
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseRequest() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && req == nil {
				t.Error("ParseRequest() returned nil request without error")
			}
			if !tt.wantErr && req != nil {
				if req.Cmd != 25 {
					t.Errorf("ParseRequest() cmd = %v, want 25", req.Cmd)
				}
			}
		})
	}
}

func TestProto31CommandName(t *testing.T) {
	tests := []struct {
		cmd  uint32
		want string
	}{
		{0, "WINBINDD_INTERFACE_VERSION"},
		{9, "WINBINDD_GETPWENT"},
		{31, "WINBINDD_PING_DC"},
		{43, "WINBINDD_NETBIOS_NAME"},
		{58, "WINBINDD_CCACHE_SAVE"},
	}

	for _, tt := range tests {
		if got := Proto31CommandName(tt.cmd); got != tt.want {
			t.Fatalf("Proto31CommandName(%d) = %q, want %q", tt.cmd, got, tt.want)
		}
	}
}

func TestNativeRequestFlagsAndTrailingExtraLength(t *testing.T) {
	for _, size := range []uint32{2128, 2136} {
		_, extraOffset, _ := NativeRequestLayout(size)
		packet := make([]byte, int(size)+3)
		binary.LittleEndian.PutUint32(packet, size)
		binary.LittleEndian.PutUint32(packet[20:], ^uint32(0))
		binary.LittleEndian.PutUint32(packet[extraOffset:], 3)
		copy(packet[size:], []byte("ok\x00"))
		request, err := ParseRequest(packet)
		if err != nil || request.ExtraLen != 3 || string(request.ExtraData) != "ok\x00" {
			t.Fatalf("native size%d: %+v %v", size, request, err)
		}
		if _, err := ParseRequest(packet[:size]); err == nil {
			t.Fatalf("accepted missing native extra bytes for size%d", size)
		}
	}
}

func TestParseRequestCopiesFixedFieldsAndExtraData(t *testing.T) {
	for _, test := range []struct {
		name   string
		length uint32
	}{
		{name: "legacy", length: 0},
		{name: "native 2128", length: 2128},
		{name: "native 2136", length: 2136},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixedLength := 1824
			if test.length != 0 {
				fixedLength = int(test.length)
			}
			packet := make([]byte, fixedLength+3)
			binary.LittleEndian.PutUint32(packet[0:4], test.length)
			binary.LittleEndian.PutUint32(packet[4:8], WinbindCmdPing)
			binary.LittleEndian.PutUint32(packet[8:12], 17)
			binary.LittleEndian.PutUint32(packet[12:16], 42)
			binary.LittleEndian.PutUint32(packet[16:20], 23)
			binary.LittleEndian.PutUint32(packet[20:24], 3)
			packet[24], packet[280], packet[536], packet[800] = 1, 2, 3, 4
			binary.LittleEndian.PutUint32(packet[792:796], 123)
			binary.LittleEndian.PutUint32(packet[796:800], 456)
			expectedFlags := uint32(23)
			dataOffset, extraOffset, native := NativeRequestLayout(test.length)
			if native {
				expectedFlags = 3
				binary.LittleEndian.PutUint32(packet[extraOffset:], 3)
			}
			copy(packet[fixedLength:], []byte{0, 0x80, 0xff})

			request, err := ParseRequest(packet)
			if err != nil {
				t.Fatal(err)
			}
			if request.Length != test.length || request.Cmd != WinbindCmdPing || request.OrigCmd != 17 ||
				request.Pid != 42 || request.Flags != expectedFlags ||
				request.Domain[0] != 1 || request.Agent[0] != 2 || request.AgentExtra[0] != 3 ||
				request.UID != 123 || request.GID != 456 || request.Data[0] != 4 ||
				!bytes.Equal(request.ExtraData, []byte{0, 0x80, 0xff}) {
				t.Fatalf("unexpected decoded request: %+v", request)
			}
			if native && !bytes.Equal(request.CommandData, packet[dataOffset:extraOffset]) {
				t.Fatal("native command data differs from input")
			}
			packet[24], packet[280], packet[536], packet[800], packet[fixedLength+1] = 0, 0, 0, 0, 0
			if native {
				packet[dataOffset] ^= 0xff
				if bytes.Equal(request.CommandData, packet[dataOffset:extraOffset]) {
					t.Fatal("command data retained caller-owned input")
				}
			}
			if request.Domain[0] != 1 || request.Agent[0] != 2 || request.AgentExtra[0] != 3 ||
				request.Data[0] != 4 || request.ExtraData[1] != 0x80 {
				t.Fatal("request retained caller-owned input")
			}
		})
	}
}

func FuzzParseRequest(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 1824))
	for _, size := range []uint32{2128, 2136} {
		packet := make([]byte, size)
		binary.LittleEndian.PutUint32(packet, size)
		f.Add(packet)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		before := append([]byte(nil), data...)
		request, err := ParseRequest(data)
		if !bytes.Equal(before, data) {
			t.Fatal("parser mutated input")
		}
		if err == nil && (len(request.ExtraData) > WinbindMaxExtraData || len(request.ExtraData) != int(request.ExtraLen)) {
			t.Fatal("unbounded or inconsistent extra data")
		}
	})
}

func FuzzResponseSerialization(f *testing.F) {
	f.Add([]byte("sample\x00"), uint32(WinbindResultOK))
	f.Fuzz(func(t *testing.T, extra []byte, result uint32) {
		if len(extra) > WinbindMaxExtraData {
			return
		}
		response := &WinbinddResponse{Result: result % 3, StructVersion: 2, ExtraData: extra}
		copy(response.Data[:], extra)
		wire, err := response.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		if int(binary.LittleEndian.Uint32(wire)) != len(wire) || binary.LittleEndian.Uint32(wire[4:8]) != response.Result || !bytes.Equal(wire[8:4008], response.Data[:]) || !bytes.Equal(wire[4008:], extra) {
			t.Fatal("serialization round trip mismatch")
		}
	})
}

func TestResponseSerializationWireLengthOverride(t *testing.T) {
	for _, override := range []uint32{0, 123} {
		response := &WinbinddResponse{
			Result:             WinbindResultError,
			WireLengthOverride: override,
			ExtraData:          []byte{0, 0x80, 0xff},
		}
		response.Data[0] = 0xfe
		wire, err := response.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		const actualLength = 4011
		wantLength := uint32(actualLength)
		if override != 0 {
			wantLength = override
		}
		if len(wire) != actualLength || response.Length != actualLength || binary.LittleEndian.Uint32(wire[:4]) != wantLength ||
			binary.LittleEndian.Uint32(wire[4:8]) != WinbindResultError ||
			!bytes.Equal(wire[8:4008], response.Data[:]) ||
			!bytes.Equal(wire[4008:], response.ExtraData) {
			t.Fatal("response wire layout does not match the requested override")
		}
		response.Data[0], response.ExtraData[1] = 0, 0
		if wire[8] != 0xfe || wire[4009] != 0x80 {
			t.Fatal("response wire aliases caller data")
		}
	}
}

func TestParseRequestRejectsTruncationAndForgedExtraLength(t *testing.T) {
	for _, size := range []int{24, 280, 800, 1823} {
		if _, err := ParseRequest(make([]byte, size)); err == nil {
			t.Fatalf("accepted truncated fixed frame of %d bytes", size)
		}
	}
	for _, extra := range []uint32{1, WinbindMaxExtraData + 1, ^uint32(0)} {
		packet := make([]byte, 1824)
		binary.LittleEndian.PutUint32(packet[20:], extra)
		if _, err := ParseRequest(packet); err == nil {
			t.Fatalf("accepted unavailable extra length %d", extra)
		}
	}
}

func writeRequestUint32(t *testing.T, buf *bytes.Buffer, value uint32) {
	t.Helper()
	if err := binary.Write(buf, binary.LittleEndian, value); err != nil {
		t.Fatalf("write request fixture: %v", err)
	}
}

func TestParseRequestDecodesGetPwUidFromNSSWinbindOverlay(t *testing.T) {
	buf := bytes.NewBuffer(nil)
	writeRequestUint32(t, buf, uint32(0))
	writeRequestUint32(t, buf, uint32(WinbindCmdGetUserByUID))
	writeRequestUint32(t, buf, uint32(WinbindCmdGetUserByUID))
	writeRequestUint32(t, buf, uint32(1))
	writeRequestUint32(t, buf, uint32(0x00020000))
	writeRequestUint32(t, buf, uint32(0))
	buf.Write(make([]byte, 256))
	agent := make([]byte, 256)
	SetString(agent, "nss_winbind")
	binary.LittleEndian.PutUint32(agent[32:36], 5018)
	buf.Write(agent)
	buf.Write(make([]byte, 256))
	writeRequestUint32(t, buf, uint32(0))
	writeRequestUint32(t, buf, uint32(0))
	buf.Write(make([]byte, 1024))

	req, err := ParseRequest(buf.Bytes())
	if err != nil {
		t.Fatalf("ParseRequest() error = %v", err)
	}
	if req.UID != 5018 {
		t.Fatalf("ParseRequest() UID = %d, want 5018", req.UID)
	}
}

func TestParseRequestDecodesGetGrGidFromNSSWinbindOverlay(t *testing.T) {
	buf := bytes.NewBuffer(nil)
	writeRequestUint32(t, buf, uint32(0))
	writeRequestUint32(t, buf, uint32(WinbindCmdGetGroupByGID))
	writeRequestUint32(t, buf, uint32(WinbindCmdGetGroupByGID))
	writeRequestUint32(t, buf, uint32(1))
	writeRequestUint32(t, buf, uint32(0x00020000))
	writeRequestUint32(t, buf, uint32(0))
	buf.Write(make([]byte, 256))
	agent := make([]byte, 256)
	SetString(agent, "nss_winbind")
	binary.LittleEndian.PutUint32(agent[32:36], 5032)
	buf.Write(agent)
	buf.Write(make([]byte, 256))
	writeRequestUint32(t, buf, uint32(0))
	writeRequestUint32(t, buf, uint32(0))
	buf.Write(make([]byte, 1024))

	req, err := ParseRequest(buf.Bytes())
	if err != nil {
		t.Fatalf("ParseRequest() error = %v", err)
	}
	if req.GID != 5032 {
		t.Fatalf("ParseRequest() GID = %d, want 5032", req.GID)
	}
}

func TestParseRequestKeepsCanonicalGetGrGidWhenOverlayEmpty(t *testing.T) {
	buf := bytes.NewBuffer(nil)
	writeRequestUint32(t, buf, uint32(0))
	writeRequestUint32(t, buf, uint32(WinbindCmdGetGroupByGID))
	writeRequestUint32(t, buf, uint32(WinbindCmdGetGroupByGID))
	writeRequestUint32(t, buf, uint32(1))
	writeRequestUint32(t, buf, uint32(0))
	writeRequestUint32(t, buf, uint32(0))
	buf.Write(make([]byte, 256))
	buf.Write(make([]byte, 256))
	buf.Write(make([]byte, 256))
	writeRequestUint32(t, buf, uint32(0))
	writeRequestUint32(t, buf, uint32(4001))
	buf.Write(make([]byte, 1024))

	req, err := ParseRequest(buf.Bytes())
	if err != nil {
		t.Fatalf("ParseRequest() error = %v", err)
	}
	if req.GID != 4001 {
		t.Fatalf("ParseRequest() GID = %d, want 4001", req.GID)
	}
}

func TestParseRequestKeepsCanonicalGetPwUidWhenOverlayEmpty(t *testing.T) {
	buf := bytes.NewBuffer(nil)
	writeRequestUint32(t, buf, uint32(0))
	writeRequestUint32(t, buf, uint32(WinbindCmdGetUserByUID))
	writeRequestUint32(t, buf, uint32(WinbindCmdGetUserByUID))
	writeRequestUint32(t, buf, uint32(1))
	writeRequestUint32(t, buf, uint32(0))
	writeRequestUint32(t, buf, uint32(0))
	buf.Write(make([]byte, 256))
	buf.Write(make([]byte, 256))
	buf.Write(make([]byte, 256))
	writeRequestUint32(t, buf, uint32(2001))
	writeRequestUint32(t, buf, uint32(0))
	buf.Write(make([]byte, 1024))

	req, err := ParseRequest(buf.Bytes())
	if err != nil {
		t.Fatalf("ParseRequest() error = %v", err)
	}
	if req.UID != 2001 {
		t.Fatalf("ParseRequest() UID = %d, want 2001", req.UID)
	}
}

func TestParseRequestDecodesGetGrGidFrom2136NSSLayoutCommandData(t *testing.T) {
	buf := bytes.NewBuffer(nil)
	writeRequestUint32(t, buf, uint32(2136))
	writeRequestUint32(t, buf, uint32(WinbindCmdGetGroupByGID))
	writeRequestUint32(t, buf, uint32(0))
	writeRequestUint32(t, buf, uint32(492099))
	writeRequestUint32(t, buf, uint32(0x00020000))
	writeRequestUint32(t, buf, uint32(0))
	buf.Write(make([]byte, 256))
	agent := make([]byte, 256)
	SetString(agent, "nss_winbind")
	binary.LittleEndian.PutUint32(agent[40:44], 5032)
	buf.Write(agent)
	buf.Write(make([]byte, 256))
	writeRequestUint32(t, buf, uint32(0))
	writeRequestUint32(t, buf, uint32(0))
	buf.Write(make([]byte, 1024))
	buf.Write(make([]byte, 312))

	req, err := ParseRequest(buf.Bytes())
	if err != nil {
		t.Fatalf("ParseRequest() error = %v", err)
	}
	if req.GID != 5032 {
		t.Fatalf("ParseRequest() GID = %d, want 5032", req.GID)
	}
}

func TestParseRequestDecodesGetPwUidFrom2136NSSLayoutCommandData(t *testing.T) {
	buf := bytes.NewBuffer(nil)
	writeRequestUint32(t, buf, uint32(2136))
	writeRequestUint32(t, buf, uint32(WinbindCmdGetUserByUID))
	writeRequestUint32(t, buf, uint32(0))
	writeRequestUint32(t, buf, uint32(492099))
	writeRequestUint32(t, buf, uint32(0x00020000))
	writeRequestUint32(t, buf, uint32(0))
	buf.Write(make([]byte, 256))
	agent := make([]byte, 256)
	SetString(agent, "nss_winbind")
	binary.LittleEndian.PutUint32(agent[40:44], 5018)
	buf.Write(agent)
	buf.Write(make([]byte, 256))
	writeRequestUint32(t, buf, uint32(0))
	writeRequestUint32(t, buf, uint32(0))
	buf.Write(make([]byte, 1024))
	buf.Write(make([]byte, 312))

	req, err := ParseRequest(buf.Bytes())
	if err != nil {
		t.Fatalf("ParseRequest() error = %v", err)
	}
	if req.UID != 5018 {
		t.Fatalf("ParseRequest() UID = %d, want 5018", req.UID)
	}
}

// TestSerialize tests the WinbinddResponse.Serialize function
func TestSerialize(t *testing.T) {
	tests := []struct {
		name     string
		response *WinbinddResponse
		wantErr  bool
	}{
		{
			name: "Simple OK response",
			response: &WinbinddResponse{
				Result: WinbindResultOK,
			},
			wantErr: false,
		},
		{
			name: "Error response",
			response: &WinbinddResponse{
				Result: WinbindResultError,
			},
			wantErr: false,
		},
		{
			name: "Response with extra data",
			response: &WinbinddResponse{
				Result:    WinbindResultOK,
				ExtraData: []byte("test data"),
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := tt.response.Serialize()
			if (err != nil) != tt.wantErr {
				t.Errorf("Serialize() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr {
				if len(data) < 8 {
					t.Errorf("Serialize() returned data too short: %d bytes", len(data))
				}
				// Verify the response structure has at least the header + fixed data + extra data.
				minExpectedLen := 8 + len(tt.response.Data) + len(tt.response.ExtraData)
				if len(data) < minExpectedLen {
					t.Errorf("Serialize() length = %d, want at least %d", len(data), minExpectedLen)
				}
			}
		})
	}
}

func TestSerializeCarriesActualResultCode(t *testing.T) {
	for _, result := range []uint32{WinbindResultError, WinbindResultPending, WinbindResultOK} {
		response := &WinbinddResponse{Result: result, StructVersion: 2}
		wire, err := response.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		if got := binary.LittleEndian.Uint32(wire[4:8]); got != result {
			t.Fatalf("result=%d serialized as %d", result, got)
		}
	}
}

func TestEncodeHeaderBounds(t *testing.T) {
	resp := &WinbinddResponse{
		Length: 7, Result: WinbindResultPending, StructVersion: 33,
		WireLengthOverride: 17, ExtraLen: 99, ExtraData: make([]byte, WinbindMaxExtraData+1),
	}
	if _, err := resp.EncodeHeader(); err == nil || resp.Length != 7 {
		t.Fatalf("oversized header: err=%v, Length=%d", err, resp.Length)
	}
	if wire, err := resp.Serialize(); err == nil || wire != nil || resp.Length != 7 {
		t.Fatalf("oversized serialization: err=%v, bytes=%d, Length=%d", err, len(wire), resp.Length)
	}
	resp.ExtraData = resp.ExtraData[:WinbindMaxExtraData]
	header, err := resp.EncodeHeader()
	if err != nil {
		t.Fatal(err)
	}
	if resp.Length != 4008+WinbindMaxExtraData || binary.LittleEndian.Uint32(header[:4]) != 17 ||
		binary.LittleEndian.Uint32(header[4:]) != WinbindResultPending {
		t.Fatalf("invalid header %x or actual length %d", header, resp.Length)
	}
}

func BenchmarkLargeGroupSerialization(b *testing.B) {
	for _, members := range []int{100, 10000} {
		b.Run(fmt.Sprint(members), func(b *testing.B) {
			extra := bytes.Repeat([]byte("fixture-member,"), members)
			response := &WinbinddResponse{Result: WinbindResultOK, ExtraData: extra}
			b.ReportAllocs()
			b.SetBytes(int64(len(extra)))
			b.ResetTimer()
			for index := 0; index < b.N; index++ {
				if _, err := response.Serialize(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestSerializeWireLengthOverride(t *testing.T) {
	resp := &WinbinddResponse{
		StructVersion:      2,
		WireLengthOverride: 4018,
	}

	data, err := resp.Serialize()
	if err != nil {
		t.Fatalf("Serialize() error = %v", err)
	}

	if got := binary.LittleEndian.Uint32(data[0:4]); got != 4018 {
		t.Fatalf("wire length header = %d, want %d", got, 4018)
	}
	if got := len(data); got != 4008 {
		t.Fatalf("serialized length = %d, want %d", got, 4008)
	}
	if got := resp.Length; got != 4008 {
		t.Fatalf("response Length field = %d, want %d", got, 4008)
	}
}

// TestConstants verifies important protocol constants
func TestConstants(t *testing.T) {
	tests := []struct {
		name     string
		constant uint32
		expected uint32
	}{
		{"WINBINDD_INFO", WinbindCmdInfo, 33},
		{"WINBINDD_PING", WinbindCmdPing, 25},
		{"WINBINDD_INTERFACE_VERSION_OP", WinbindCmdInterfaceVersion, 27},
		{"WINBINDD_DOMAIN_NAME", WinbindCmdDomainName, 34},
		{"WINBINDD_NETBIOS_NAME", WinbindCmdNetBIOSName, 42},
		{"WINBINDD_OK", WinbindResultOK, 2},
		{"WINBINDD_ERROR", WinbindResultError, 0},
		{"WINBINDD_PENDING", WinbindResultPending, 1},
		{"FSTRING_LEN", WinbindFixedStringLen, 256},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.constant != tt.expected {
				t.Errorf("%s = %d, want %d", tt.name, tt.constant, tt.expected)
			}
		})
	}
}

// TestWinpasswdStructure tests the Winpasswd structure
func TestWinpasswdStructure(t *testing.T) {
	passwd := Winpasswd{
		PWUID: 1000,
		PWGID: 1000,
	}

	SetString(passwd.PWName[:], "testuser")
	SetString(passwd.PWPasswd[:], "x")
	SetString(passwd.PWShell[:], "/bin/bash")

	nameStr := ExtractString(passwd.PWName[:])
	if nameStr != "testuser" {
		t.Errorf("PWName = %q, want %q", nameStr, "testuser")
	}

	if passwd.PWUID != 1000 {
		t.Errorf("PWUID = %d, want 1000", passwd.PWUID)
	}

	if passwd.PWGID != 1000 {
		t.Errorf("PWGID = %d, want 1000", passwd.PWGID)
	}
}

// TestWingroupStructure tests the Wingroup structure
func TestWingroupStructure(t *testing.T) {
	group := Wingroup{
		GRGID:    2000,
		NumGrMem: 3,
	}

	SetString(group.GRName[:], "testgroup")
	SetString(group.GRPasswd[:], "x")

	nameStr := ExtractString(group.GRName[:])
	if nameStr != "testgroup" {
		t.Errorf("GRName = %q, want %q", nameStr, "testgroup")
	}

	if group.GRGID != 2000 {
		t.Errorf("GRGID = %d, want 2000", group.GRGID)
	}

	if group.NumGrMem != 3 {
		t.Errorf("NumGrMem = %d, want 3", group.NumGrMem)
	}
}
