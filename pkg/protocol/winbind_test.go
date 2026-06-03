package protocol

import (
	"bytes"
	"encoding/binary"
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

func TestParseRequestDecodesGetPwUidFromNSSWinbindOverlay(t *testing.T) {
	buf := bytes.NewBuffer(nil)
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(WINBINDD_GETPWUID))
	binary.Write(buf, binary.LittleEndian, uint32(WINBINDD_GETPWUID))
	binary.Write(buf, binary.LittleEndian, uint32(1))
	binary.Write(buf, binary.LittleEndian, uint32(0x00020000))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	buf.Write(make([]byte, 256))
	agent := make([]byte, 256)
	SetString(agent, "nss_winbind")
	binary.LittleEndian.PutUint32(agent[32:36], 5018)
	buf.Write(agent)
	buf.Write(make([]byte, 256))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(0))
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
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(WINBINDD_GETGRGID))
	binary.Write(buf, binary.LittleEndian, uint32(WINBINDD_GETGRGID))
	binary.Write(buf, binary.LittleEndian, uint32(1))
	binary.Write(buf, binary.LittleEndian, uint32(0x00020000))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	buf.Write(make([]byte, 256))
	agent := make([]byte, 256)
	SetString(agent, "nss_winbind")
	binary.LittleEndian.PutUint32(agent[32:36], 5032)
	buf.Write(agent)
	buf.Write(make([]byte, 256))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(0))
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
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(WINBINDD_GETGRGID))
	binary.Write(buf, binary.LittleEndian, uint32(WINBINDD_GETGRGID))
	binary.Write(buf, binary.LittleEndian, uint32(1))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	buf.Write(make([]byte, 256))
	buf.Write(make([]byte, 256))
	buf.Write(make([]byte, 256))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(4001))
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
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(WINBINDD_GETPWUID))
	binary.Write(buf, binary.LittleEndian, uint32(WINBINDD_GETPWUID))
	binary.Write(buf, binary.LittleEndian, uint32(1))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	buf.Write(make([]byte, 256))
	buf.Write(make([]byte, 256))
	buf.Write(make([]byte, 256))
	binary.Write(buf, binary.LittleEndian, uint32(2001))
	binary.Write(buf, binary.LittleEndian, uint32(0))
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
	binary.Write(buf, binary.LittleEndian, uint32(2136))
	binary.Write(buf, binary.LittleEndian, uint32(WINBINDD_GETGRGID))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(492099))
	binary.Write(buf, binary.LittleEndian, uint32(0x00020000))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	buf.Write(make([]byte, 256))
	agent := make([]byte, 256)
	SetString(agent, "nss_winbind")
	binary.LittleEndian.PutUint32(agent[40:44], 5032)
	buf.Write(agent)
	buf.Write(make([]byte, 256))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(0))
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
	binary.Write(buf, binary.LittleEndian, uint32(2136))
	binary.Write(buf, binary.LittleEndian, uint32(WINBINDD_GETPWUID))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(492099))
	binary.Write(buf, binary.LittleEndian, uint32(0x00020000))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	buf.Write(make([]byte, 256))
	agent := make([]byte, 256)
	SetString(agent, "nss_winbind")
	binary.LittleEndian.PutUint32(agent[40:44], 5018)
	buf.Write(agent)
	buf.Write(make([]byte, 256))
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(0))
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
				Result: WINBINDD_OK,
			},
			wantErr: false,
		},
		{
			name: "Error response",
			response: &WinbinddResponse{
				Result: WINBINDD_ERROR,
			},
			wantErr: false,
		},
		{
			name: "Response with extra data",
			response: &WinbinddResponse{
				Result:    WINBINDD_OK,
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
		{"WINBINDD_INFO", WINBINDD_INFO, 33},
		{"WINBINDD_PING", WINBINDD_PING, 25},
		{"WINBINDD_INTERFACE_VERSION_OP", WINBINDD_INTERFACE_VERSION_OP, 27},
		{"WINBINDD_DOMAIN_NAME", WINBINDD_DOMAIN_NAME, 34},
		{"WINBINDD_NETBIOS_NAME", WINBINDD_NETBIOS_NAME, 42},
		{"WINBINDD_OK", WINBINDD_OK, 2},
		{"WINBINDD_ERROR", WINBINDD_ERROR, 0},
		{"WINBINDD_PENDING", WINBINDD_PENDING, 1},
		{"FSTRING_LEN", FSTRING_LEN, 256},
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
