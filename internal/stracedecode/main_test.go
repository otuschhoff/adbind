package stracedecode

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/internal/testutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func fixtureUint32(t *testing.T, value int) uint32 {
	t.Helper()
	if value < 0 || uint64(value) > math.MaxUint32 {
		t.Fatalf("fixture value %d exceeds uint32", value)
		return 0
	}
	return uint32(value)
}

func syntheticReferenceTrace(t *testing.T, scenario string) string {
	t.Helper()
	const domainSID = "S-1-5-21-647557796-3002075530-702996772"
	sid := domainSID + "-7507"
	var command uint32
	payload := make([]byte, 4000)
	var extra, sideband []byte
	switch scenario {
	case "wbinfo-r":
		command = 6
		gids := []uint32{5000, 7001, 7002}
		binary.LittleEndian.PutUint32(payload[:4], fixtureUint32(t, len(gids)))
		extra = make([]byte, 4*len(gids))
		for index, gid := range gids {
			binary.LittleEndian.PutUint32(extra[index*4:], gid)
		}
	case "wbinfo-S", "wbinfo-Y":
		command = 25
		sideband = []byte(sid + "\n\x00")
		extra = []byte("U10001\n\x00")
		if scenario == "wbinfo-Y" {
			extra = []byte("G7001\n\x00")
		}
	case "wbinfo--user-sidinfo":
		command = 3
		copy(payload[:256], "user01")
		copy(payload[256:512], "*")
		binary.LittleEndian.PutUint32(payload[512:516], 10001)
		binary.LittleEndian.PutUint32(payload[516:520], 5000)
		copy(payload[520:776], "Example User One (Consultant)")
		copy(payload[776:1032], "/fme/users/user01")
		copy(payload[1032:1288], "/bin/bash")
	case "wbinfo--user-sids", "wbinfo--user-domgroups", "fail-user-sids", "wbinfo--sid-aliases", "fail-sid-aliases":
		command = 44
		count := 156
		firstSID := sid
		if scenario == "wbinfo--user-domgroups" || scenario == "fail-user-sids" {
			command = 45
		}
		if scenario == "fail-user-sids" || scenario == "fail-sid-aliases" {
			sid = domainSID + "-12749"
		}
		if scenario == "wbinfo--sid-aliases" || scenario == "fail-sid-aliases" {
			command = 46
			if scenario == "fail-sid-aliases" {
				command = 47
			}
			count = 4
			firstSID = domainSID + "-26265"
			sideband = []byte(sid + "\n\x00")
		}
		binary.LittleEndian.PutUint32(payload[:4], uint32(count))
		var list strings.Builder
		list.WriteString(firstSID + "\n")
		for index := 1; index < count; index++ {
			fmt.Fprintf(&list, "S-1-5-21-5-7-6-%d\n", 10000+index)
		}
		list.WriteByte(0)
		extra = []byte(list.String())
	default:
		t.Fatalf("unknown synthetic trace scenario %q", scenario)
	}
	request := make([]byte, 2128)
	binary.LittleEndian.PutUint32(request[:4], fixtureUint32(t, len(request)))
	binary.LittleEndian.PutUint32(request[4:8], command)
	copy(request[280:], "wbinfo")
	if len(sideband) == 0 {
		copy(request[320:], sid)
	}
	response := make([]byte, 4008+len(extra))
	binary.LittleEndian.PutUint32(response[:4], fixtureUint32(t, len(response)))
	binary.LittleEndian.PutUint32(response[4:8], 2)
	copy(response[8:], payload)
	copy(response[4008:], extra)
	records := []testutil.TraceIO{
		{Operation: "write", Data: request[:8]},
		{Operation: "write", Data: request[8:]},
	}
	if len(sideband) != 0 {
		records = append(records, testutil.TraceIO{Operation: "write", Data: sideband})
	}
	records = append(records, testutil.TraceIO{Operation: "read", Data: response[:4]}, testutil.TraceIO{Operation: "read", Data: response[4:4008]})
	if len(extra) != 0 {
		records = append(records, testutil.TraceIO{Operation: "read", Data: response[4008:]})
	}
	return testutil.WriteSyntheticStrace(t, records...)
}

func TestDumpPacketFlagIsolation(t *testing.T) {
	path := syntheticReferenceTrace(t, "wbinfo-r")
	enabled := newCommand(nil)
	if err := enabled.PersistentFlags().Set("dump-packet", "true"); err != nil {
		t.Fatal(err)
	}
	defaults := newCommand(nil)

	var enabledOut, defaultOut bytes.Buffer
	enabled.SetArgs([]string{"show", "--file", path})
	enabled.SetOut(&enabledOut)
	defaults.SetArgs([]string{"show", "--file", path})
	defaults.SetOut(&defaultOut)

	if err := enabled.Execute(); err != nil {
		t.Fatal(err)
	}
	if err := defaults.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(defaultOut.String(), "packet 1:") {
		t.Fatal("default instance rendered no packets")
	}
	for _, packet := range []string{"request", "response"} {
		heading := "hexdump (" + packet + "):"
		if !strings.Contains(enabledOut.String(), heading) {
			t.Errorf("enabled instance lost the %s hexdump after another command was created", packet)
		}
		if strings.Contains(defaultOut.String(), heading) {
			t.Errorf("default instance inherited the %s hexdump", packet)
		}
	}
}

func TestDumpPacketFlagExplicitValues(t *testing.T) {
	path := syntheticReferenceTrace(t, "wbinfo-r")
	for _, tc := range []struct {
		name string
		flag string
		want bool
	}{
		{name: "bare flag enables dumps", flag: "--dump-packet", want: true},
		{name: "explicit false disables dumps", flag: "--dump-packet=false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newCommand(nil)
			var out bytes.Buffer
			cmd.SetArgs([]string{"show", "--file", path, tc.flag})
			cmd.SetOut(&out)
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			for _, packet := range []string{"request", "response"} {
				got := strings.Contains(out.String(), "hexdump ("+packet+"):")
				if got != tc.want {
					t.Errorf("%s hexdump present = %t, want %t", packet, got, tc.want)
				}
			}
		})
	}
}

type recordingConn struct {
	net.Conn
	writes [][]byte
}

func (c *recordingConn) Write(p []byte) (int, error) {
	copyBuf := append([]byte(nil), p...)
	c.writes = append(c.writes, copyBuf)
	return c.Conn.Write(p)
}

func TestParsePacketFilter(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantNums  []int
		wantError bool
	}{
		{
			name:     "empty filter",
			input:    "",
			wantNums: []int{},
		},
		{
			name:     "single number",
			input:    "1",
			wantNums: []int{1},
		},
		{
			name:     "multiple single numbers",
			input:    "1,3,5",
			wantNums: []int{1, 3, 5},
		},
		{
			name:     "range",
			input:    "6-9",
			wantNums: []int{6, 7, 8, 9},
		},
		{
			name:     "mixed single and range",
			input:    "1,3,6-9",
			wantNums: []int{1, 3, 6, 7, 8, 9},
		},
		{
			name:     "range at start",
			input:    "1-3,5",
			wantNums: []int{1, 2, 3, 5},
		},
		{
			name:     "whitespace handling",
			input:    "1 , 3 , 6 - 9",
			wantNums: []int{1, 3, 6, 7, 8, 9},
		},
		{
			name:      "zero packet number",
			input:     "0",
			wantError: true,
		},
		{
			name:      "negative packet number",
			input:     "-1",
			wantError: true,
		},
		{
			name:      "invalid range",
			input:     "9-6",
			wantError: true,
		},
		{
			name:      "invalid range format",
			input:     "5-7-6",
			wantError: true,
		},
		{
			name:      "non-numeric",
			input:     "abc",
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filter, err := parsePacketFilter(tt.input)
			if (err != nil) != tt.wantError {
				t.Fatalf("parsePacketFilter() error = %v, wantError %v", err, tt.wantError)
			}
			if tt.wantError {
				return
			}

			for num := range 12 {
				if got, want := filter.contains(num), slices.Contains(tt.wantNums, num); got != want {
					t.Fatalf("packet %d: included = %t, want %t", num, got, want)
				}
			}
		})
	}
}

func TestParseCommandFilter(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantCmds  []uint32
		wantError bool
	}{
		{
			name:     "empty filter",
			input:    "",
			wantCmds: []uint32{},
		},
		{
			name:     "single command",
			input:    "0",
			wantCmds: []uint32{0},
		},
		{
			name:     "multiple commands",
			input:    "0,18,25",
			wantCmds: []uint32{0, 18, 25},
		},
		{
			name:     "whitespace handling",
			input:    "0 , 18 , 25",
			wantCmds: []uint32{0, 18, 25},
		},
		{
			name:      "non-numeric",
			input:     "abc",
			wantError: true,
		},
		{
			name:     "large command number",
			input:    "4294967295",
			wantCmds: []uint32{4294967295},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filter, err := parseCommandFilter(tt.input)
			if (err != nil) != tt.wantError {
				t.Fatalf("parseCommandFilter() error = %v, wantError %v", err, tt.wantError)
			}
			if tt.wantError {
				return
			}

			for _, cmd := range tt.wantCmds {
				if !filter[cmd] {
					t.Fatalf("expected cmd %d to be included", cmd)
				}
			}

			if len(filter) != len(tt.wantCmds) {
				t.Fatalf("expected %d commands, got %d", len(tt.wantCmds), len(filter))
			}
		})
	}
}

func TestParseIgnoreCmdMismatchFilter(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantCmds  []uint32
		wantError bool
	}{
		{
			name:     "empty filter",
			input:    "",
			wantCmds: []uint32{},
		},
		{
			name:     "single command",
			input:    "46",
			wantCmds: []uint32{46},
		},
		{
			name:     "multiple commands",
			input:    "44,45,46",
			wantCmds: []uint32{44, 45, 46},
		},
		{
			name:     "range",
			input:    "100-103",
			wantCmds: []uint32{100, 101, 102, 103},
		},
		{
			name:     "mixed single and range",
			input:    "46,100-102",
			wantCmds: []uint32{46, 100, 101, 102},
		},
		{
			name:     "whitespace handling",
			input:    " 46 , 100 - 102 ",
			wantCmds: []uint32{46, 100, 101, 102},
		},
		{
			name:      "invalid range order",
			input:     "102-100",
			wantError: true,
		},
		{
			name:      "invalid range format",
			input:     "5-7-6",
			wantError: true,
		},
		{
			name:      "non numeric",
			input:     "abc",
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filter, err := parseIgnoreCmdMismatchFilter(tt.input)
			if (err != nil) != tt.wantError {
				t.Fatalf("parseIgnoreCmdMismatchFilter() error = %v, wantError %v", err, tt.wantError)
			}
			if tt.wantError {
				return
			}

			for cmd := range uint32(105) {
				if got, want := filter.contains(cmd), slices.Contains(tt.wantCmds, cmd); got != want {
					t.Fatalf("command %d: included = %t, want %t", cmd, got, want)
				}
			}
		})
	}
}

func TestParseExecveArgs(t *testing.T) {
	line := "123 execve(\"/usr/bin/wbinfo\", [\"wbinfo\", \"-u\", \"--foo=bar\"], 0x0) = 0"
	args, ok := parseExecveArgs(line)
	if !ok {
		t.Fatalf("expected execve args to parse")
	}
	if len(args) != 3 {
		t.Fatalf("expected 3 args, got %d", len(args))
	}
	if args[0] != "wbinfo" || args[1] != "-u" || args[2] != "--foo=bar" {
		t.Fatalf("unexpected args: %v", args)
	}

	other := "execve(\"/usr/bin/id\", [\"id\"], 0x0) = 0"
	if _, otherOK := parseExecveArgs(other); otherOK {
		t.Fatalf("expected non-wbinfo execve to be ignored")
	}

	pidPrefixed := "[pid 34567] execve(\"/usr/bin/wbinfo\", [\"wbinfo\", \"--pam-logon\", \"alice%secret\"], 0x7ffd) = 0"
	args, ok = parseExecveArgs(pidPrefixed)
	if !ok {
		t.Fatalf("expected pid-prefixed execve args to parse")
	}
	if len(args) != 3 {
		t.Fatalf("expected 3 args from pid-prefixed execve, got %d", len(args))
	}
	if args[0] != "wbinfo" || args[1] != "--pam-logon" || args[2] != "alice%secret" {
		t.Fatalf("unexpected pid-prefixed args: %v", args)
	}
}

func TestParseStraceCapturesWbinfoArgsFromSudoStyleTrace(t *testing.T) {
	dir := t.TempDir()
	stracePath := filepath.Join(dir, "wb-sudo-ok.strace")
	content := strings.Join([]string{
		"[pid 1000] execve(\"/usr/bin/sudo\", [\"sudo\", \"wbinfo\", \"--ping\"], 0x7fff) = 0",
		"[pid 1001] execve(\"/usr/bin/wbinfo\", [\"wbinfo\", \"--ping\"], 0x7fff) = 0",
		"[pid 1001] write(3, \"\\10\\0\\0\\0\", 4) = 4",
		"[pid 1001] read(3, \"\\10\\0\\0\\0\", 4) = 4",
	}, "\n") + "\n"
	if err := os.WriteFile(stracePath, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile() failed: %v", err)
	}

	args, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace() failed: %v", err)
	}
	if len(args) != 2 || args[0] != "wbinfo" || args[1] != "--ping" {
		t.Fatalf("unexpected wbinfo args from sudo-style trace: %v", args)
	}
	if len(packets) != 2 {
		t.Fatalf("expected 2 packets, got %d", len(packets))
	}
}

func TestParsePacketLine(t *testing.T) {
	writeLine := "10:00:00 write(3, \"X\\10\\0\", 3) = 3"
	op, data, ok, err := parsePacketLine(writeLine)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok || op != "write" {
		t.Fatalf("expected write packet, got ok=%v op=%q", ok, op)
	}
	want := []byte{'X', 8, 0}
	if !bytes.Equal(data, want) {
		t.Fatalf("unexpected write bytes: %v", data)
	}

	readLine := "10:00:00 read(3, \"A\\n\", 2) = 2"
	op, data, ok, err = parsePacketLine(readLine)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok || op != "read" {
		t.Fatalf("expected read packet, got ok=%v op=%q", ok, op)
	}
	want = []byte{'A', '\n'}
	if !bytes.Equal(data, want) {
		t.Fatalf("unexpected read bytes: %v", data)
	}

	other := "10:00:00 openat(AT_FDCWD, \"/etc/hosts\", O_RDONLY) = 3"
	op, data, ok, err = parsePacketLine(other)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok || op != "" || data != nil {
		t.Fatalf("expected non-packet line to be ignored")
	}

	pidPrefixedWrite := "3513132 21:25:07.403909 write(6, \"P\\10\\0\\0\", 4) = 4 <0.000030>"
	op, data, ok, err = parsePacketLine(pidPrefixedWrite)
	if err != nil {
		t.Fatalf("unexpected error for pid-prefixed write: %v", err)
	}
	if !ok || op != "write" {
		t.Fatalf("expected pid-prefixed write packet, got ok=%v op=%q", ok, op)
	}
	want = []byte{'P', 8, 0, 0}
	if !bytes.Equal(data, want) {
		t.Fatalf("unexpected pid-prefixed write bytes: %v", data)
	}

	pidPrefixedRead := "3513132 21:25:07.404097 read(8, \"\\250\\17\\0\\0\", 4) = 4 <0.000018>"
	op, data, ok, err = parsePacketLine(pidPrefixedRead)
	if err != nil {
		t.Fatalf("unexpected error for pid-prefixed read: %v", err)
	}
	if !ok || op != "read" {
		t.Fatalf("expected pid-prefixed read packet, got ok=%v op=%q", ok, op)
	}
	want = []byte{0xa8, 0x0f, 0x00, 0x00}
	if !bytes.Equal(data, want) {
		t.Fatalf("unexpected pid-prefixed read bytes: %v", data)
	}
}

func TestDecodeStraceStringEscapes(t *testing.T) {
	line := "write(3, \"A\\n\\t\\\\\\\"\\101\\000\", 7) = 7"
	start := len("write(3, \"")
	data, end, err := decodeStraceString(line, start)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if end <= 0 {
		t.Fatalf("expected end index to be set")
	}
	want := []byte{'A', '\n', '\t', '\\', '"', 'A', 0}
	if !bytes.Equal(data, want) {
		t.Fatalf("unexpected decode bytes: %v", data)
	}
}

func TestParseGIDsFromGetGroupsResponseMatchesWbinfoOut(t *testing.T) {
	stracePath := syntheticReferenceTrace(t, "wbinfo-r")

	_, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace failed: %v", err)
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
	if len(comparablePackets) == 0 {
		t.Fatalf("no comparable packets found in %s", stracePath)
	}

	respData, found := findGetGroupsResponse(comparablePackets)
	if !found {
		t.Fatalf("GETGROUPS response packet not found in %s", stracePath)
	}

	payload, extra := splitResponsePayload(respData)
	if len(payload) < 4 {
		t.Fatalf("GETGROUPS payload too short: %d", len(payload))
	}

	expected := []uint32{5000, 7001, 7002}

	actual, err := parseGIDsFromExtra(extra)
	if err != nil {
		t.Fatalf("parseGIDsFromExtra failed: %v", err)
	}

	countHeader := int(binary.LittleEndian.Uint32(payload[:4]))
	if countHeader != len(actual) {
		t.Fatalf("gid count mismatch header=%d parsed=%d", countHeader, len(actual))
	}

	if len(expected) != len(actual) {
		t.Fatalf("gid count mismatch expected=%d actual=%d\nexpected=%v\nactual=%v", len(expected), len(actual), expected, actual)
	}

	for i := range expected {
		if expected[i] != actual[i] {
			t.Fatalf("gid mismatch at index %d expected=%d actual=%d\nexpected=%v\nactual=%v", i, expected[i], actual[i], expected, actual)
		}
	}
}

func findGetGroupsResponse(packets []comparePacket) ([]byte, bool) {
	for i := 0; i+1 < len(packets); i++ {
		if packets[i].op == "write" && packets[i].cmd == protocol.WinbindCmdGetGroups && packets[i+1].op == "read" {
			return packets[i+1].data, true
		}
	}
	return nil, false
}

func TestExtractTrailingNonZeroSuffix(t *testing.T) {
	payload := make([]byte, 4000)
	binary.LittleEndian.PutUint32(payload[:4], 14)
	tail := []byte{0x50, 0x63, 0x51, 0x90, 0xef, 0x55, 0x00, 0x00}
	copy(payload[3992:], tail)

	offset, gotTail := extractTrailingNonZeroSuffix(payload, 4)
	if offset != 3992 {
		t.Fatalf("unexpected offset: got=%d want=3992", offset)
	}
	if !bytes.Equal(gotTail, tail) {
		t.Fatalf("unexpected tail: got=%x want=%x", gotTail, tail)
	}
}

func TestParseUint32ListLE(t *testing.T) {
	data := []byte{
		0x01, 0x00, 0x00, 0x00,
		0xff, 0x00, 0x00, 0x00,
		0x78, 0x56, 0x34, 0x12,
	}
	values := parseUint32ListLE(data)
	want := []uint32{1, 255, 0x12345678}
	if len(values) != len(want) {
		t.Fatalf("unexpected value count: got=%d want=%d", len(values), len(want))
	}
	for i := range want {
		if values[i] != want[i] {
			t.Fatalf("unexpected value at index %d: got=%d want=%d", i, values[i], want[i])
		}
	}
}

func TestCommandNameCompatLookupName(t *testing.T) {
	if got := commandName(22); got != "WINBINDD_LOOKUPNAME" {
		t.Fatalf("commandName(22) = %q, want %q", got, "WINBINDD_LOOKUPNAME")
	}
}

func TestCommandNamePingDC(t *testing.T) {
	if got := commandName(31); got != "WINBINDD_PING_DC" {
		t.Fatalf("commandName(31) = %q, want %q", got, "WINBINDD_PING_DC")
	}
}

func TestCommandNameXIDsToSIDs(t *testing.T) {
	if got := commandName(26); got != "WINBINDD_XIDS_TO_SIDS" {
		t.Fatalf("commandName(26) = %q, want %q", got, "WINBINDD_XIDS_TO_SIDS")
	}
}

func TestCommandNameLookupRIDs(t *testing.T) {
	if got := commandName(23); got != "WINBINDD_LOOKUPRIDS" {
		t.Fatalf("commandName(23) = %q, want %q", got, "WINBINDD_LOOKUPRIDS")
	}
}

func TestExtractResponseAttributesPingDC(t *testing.T) {
	resp := make([]byte, 4008+29)
	binary.LittleEndian.PutUint32(resp[0:4], fixtureUint32(t, len(resp)))
	binary.LittleEndian.PutUint32(resp[4:8], 2)
	copy(resp[4008:], []byte("LABD1-SDC19.eu.example.com\x00"))

	attrs := extractResponseAttributes(traceMetadata{}, resp, 31)
	if got := attrs["connected_dc"]; got != "\"LABD1-SDC19.eu.example.com\"" {
		t.Fatalf("connected_dc = %q, want %q", got, "\"LABD1-SDC19.eu.example.com\"")
	}
	if got := attrs["dc_count"]; got != "1" {
		t.Fatalf("dc_count = %q, want %q", got, "1")
	}
}

func TestExtractResponseAttributesXIDsToSIDs(t *testing.T) {
	sid := "S-1-5-21-647557796-3002075530-702996772-20948"
	resp := make([]byte, 4008+len(sid)+2)
	binary.LittleEndian.PutUint32(resp[0:4], fixtureUint32(t, len(resp)))
	binary.LittleEndian.PutUint32(resp[4:8], 2)
	copy(resp[4008:], []byte(sid+"\n\x00"))

	attrs := extractResponseAttributes(traceMetadata{}, resp, 26)
	if got := attrs["sid_count"]; got != "1" {
		t.Fatalf("sid_count = %q, want %q", got, "1")
	}
	if got := attrs["sid_sample"]; got != "[\"S-1-5-21-647557796-3002075530-702996772-20948\"]" {
		t.Fatalf("sid_sample = %q, unexpected", got)
	}
}

func TestParseCheckMachAccExtra(t *testing.T) {
	extra := []byte("1 user01\n2 machine$\n\x00")
	entries := parseCheckMachAccExtra(extra)
	if len(entries) != 2 {
		t.Fatalf("entry count = %d, want %d", len(entries), 2)
	}
	if entries[0].RID != 1 || entries[0].SAMAccountName != "user01" {
		t.Fatalf("first entry = %+v, want rid=1 name=user01", entries[0])
	}
	if entries[1].RID != 2 || entries[1].SAMAccountName != "machine$" {
		t.Fatalf("second entry = %+v, want rid=2 name=machine$", entries[1])
	}
}

func TestExtractResponseAttributesCheckMachAcc(t *testing.T) {
	resp := make([]byte, 4008+10)
	binary.LittleEndian.PutUint32(resp[0:4], fixtureUint32(t, len(resp)))
	binary.LittleEndian.PutUint32(resp[4:8], 2)
	copy(resp[8:], []byte("LABD\x00"))
	copy(resp[4008:], []byte("1 user01\n\x00"))

	attrs := extractResponseAttributes(traceMetadata{}, resp, protocol.WinbindCmdCheckMachineAccount)
	if got := attrs["domain"]; got != "\"LABD\"" {
		t.Fatalf("domain = %q, want %q", got, "\"LABD\"")
	}
	if got := attrs["machine_account_entries"]; got != "1" {
		t.Fatalf("machine_account_entries = %q, want %q", got, "1")
	}
	if got := attrs["machine_account_sample"]; got != "[\"rid=1 samaccountname=\\\"user01\\\"\"]" {
		t.Fatalf("machine_account_sample = %q, unexpected", got)
	}
}

func TestExtractRIDFromSID(t *testing.T) {
	rid, ok := extractRIDFromSID("S-1-5-21-5-7-6-7507")
	if !ok {
		t.Fatal("extractRIDFromSID returned ok=false")
	}
	if rid != 7507 {
		t.Fatalf("extractRIDFromSID rid = %d, want %d", rid, 7507)
	}
}

func TestExtractRequestAttributesCheckMachAccRIDFromData(t *testing.T) {
	reqLen := 2136
	buf := make([]byte, reqLen)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(reqLen))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdCheckMachineAccount)
	copy(buf[280:], []byte("wbinfo\x00"))
	copy(buf[320:], []byte("S-1-5-21-5-7-6\x00"))
	binary.LittleEndian.PutUint32(buf[800:804], 7507)

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["target_rid"]; got != "7507" {
		t.Fatalf("target_rid = %q, want %q", got, "7507")
	}
	if got := attrs["request_domain_sid"]; got != "\"S-1-5-21-5-7-6\"" {
		t.Fatalf("request_domain_sid = %q, unexpected", got)
	}
}

func TestExtractRequestAttributesCheckMachAccRIDFromSideband(t *testing.T) {
	reqLen := 2136
	buf := make([]byte, reqLen+6)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(reqLen))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdCheckMachineAccount)
	copy(buf[280:], []byte("wbinfo\x00"))
	copy(buf[320:], []byte("S-1-5-21-5-7-6\x00"))
	copy(buf[reqLen:], []byte("7507\n\x00"))

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["target_rid"]; got != "7507" {
		t.Fatalf("target_rid = %q, want %q", got, "7507")
	}
}

func TestExtractRequestAttributesCheckMachAccDomainSIDFromGroupField(t *testing.T) {
	reqLen := 2136
	buf := make([]byte, reqLen)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(reqLen))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdCheckMachineAccount)
	copy(buf[280:], []byte("wbinfo\x00"))
	copy(buf[320:], []byte("-647557796-3002075530-702996772\x00"))
	copy(buf[576:], []byte("S-1-5-21-647557796-3002075530-702996772\x00"))

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["request_domain_sid"]; got != "\"S-1-5-21-647557796-3002075530-702996772\"" {
		t.Fatalf("request_domain_sid = %q, unexpected", got)
	}
}

func TestExtractRIDFromWbinfoArgsSIDValue(t *testing.T) {
	rid, ok := extractRIDFromWbinfoArgs([]string{"wbinfo", "-R", "S-1-5-21-5-7-6-7507"})
	if !ok {
		t.Fatal("extractRIDFromWbinfoArgs returned ok=false")
	}
	if rid != 7507 {
		t.Fatalf("extractRIDFromWbinfoArgs rid = %d, want %d", rid, 7507)
	}
}

func TestExtractRIDFromWbinfoArgsSIDValueEqualsForm(t *testing.T) {
	rid, ok := extractRIDFromWbinfoArgs([]string{"wbinfo", "--lookup-rids=S-1-5-21-5-7-6-1"})
	if !ok {
		t.Fatal("extractRIDFromWbinfoArgs returned ok=false")
	}

	if rid != 1 {
		t.Fatalf("extractRIDFromWbinfoArgs rid = %d, want %d", rid, 1)
	}
}

func TestExtractRIDFromWbinfoArgsMissingValue(t *testing.T) {
	for _, flag := range []string{"-R", "--lookup-rids", "--rid-to-name"} {
		t.Run(flag, func(t *testing.T) {
			if rid, ok := extractRIDFromWbinfoArgs([]string{"wbinfo", flag}); ok || rid != 0 {
				t.Fatalf("flag without a value produced RID %d (ok=%v)", rid, ok)
			}
		})
	}
}

func TestExtractRequestAttributesCheckMachAccRIDDoesNotUseWbinfoArgs(t *testing.T) {
	reqLen := 2136
	buf := make([]byte, reqLen)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(reqLen))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdCheckMachineAccount)
	copy(buf[280:], []byte("wbinfo\x00"))
	copy(buf[320:], []byte("S-1-5-21-5-7-6\x00"))

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["target_rid"]; got != "" {
		t.Fatalf("target_rid = %q, want empty when RID is not in request data", got)
	}
	if got := attrs["request_domain_sid"]; got != "\"S-1-5-21-5-7-6\"" {
		t.Fatalf("request_domain_sid = %q, unexpected", got)
	}
}

func TestExtractRequestAttributesXIDsToSIDsWithSideband(t *testing.T) {
	reqLen := 2136
	buf := make([]byte, reqLen+7)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(reqLen))
	binary.LittleEndian.PutUint32(buf[4:8], 26)
	copy(buf[280:], []byte("wbinfo\x00"))
	copy(buf[reqLen:], []byte("G7001\n\x00"))

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["xid_count"]; got != "1" {
		t.Fatalf("xid_count = %q, want %q", got, "1")
	}
	if got := attrs["xid_sample"]; got != "[\"G7001\"]" {
		t.Fatalf("xid_sample = %q, want %q", got, "[\"G7001\"]")
	}
	if got := attrs["target_gid"]; got != "7001" {
		t.Fatalf("target_gid = %q, want %q", got, "7001")
	}
}

func TestExtractRequestAttributesPingWithSIDToUIDSideband(t *testing.T) {
	reqLen := 2136
	buf := make([]byte, reqLen+50)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(reqLen))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdPing)
	copy(buf[280:], []byte("wbinfo\x00"))
	copy(buf[reqLen:], []byte("S-1-5-21-5-7-6-7507\n\x00"))

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["cmd"]; got != "25 (WINBINDD_SID2XID)" {
		t.Fatalf("cmd = %q, want %q", got, "25 (WINBINDD_SID2XID)")
	}
	if got := attrs["lookup_sid"]; got != "\"S-1-5-21-5-7-6-7507\"" {
		t.Fatalf("lookup_sid = %q, want %q", got, "\"S-1-5-21-5-7-6-7507\"")
	}
}

func TestCollectComparablePacketsPingSIDToUIDCommandName(t *testing.T) {
	reqLen := 2136
	base := make([]byte, reqLen)
	binary.LittleEndian.PutUint32(base[0:4], uint32(reqLen))
	binary.LittleEndian.PutUint32(base[4:8], protocol.WinbindCmdPing)

	resp := make([]byte, 4008)
	binary.LittleEndian.PutUint32(resp[0:4], fixtureUint32(t, len(resp)))
	binary.LittleEndian.PutUint32(resp[4:8], 2)

	packets := []stracePacket{
		{op: "write", data: base, line: 1},
		{op: "write", data: []byte("S-1-5-21-5-7-6-7507\n\x00"), line: 2},
		{op: "read", data: resp, line: 3},
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, false, false)
	if len(comparablePackets) != 2 {
		t.Fatalf("len(comparable) = %d, want 2", len(comparablePackets))
	}
	if got := comparablePackets[0].cmdName; got != "WINBINDD_SID2XID" {
		t.Fatalf("write cmdName = %q, want %q", got, "WINBINDD_SID2XID")
	}
	if got := comparablePackets[1].cmdName; got != "WINBINDD_SID2XID" {
		t.Fatalf("read cmdName = %q, want %q", got, "WINBINDD_SID2XID")
	}
}

func TestCollectComparablePacketsRetainsTruncatedReadAfterCheckMachAccSideband(t *testing.T) {
	reqLen := 2128
	base := make([]byte, reqLen)
	binary.LittleEndian.PutUint32(base[0:4], uint32(reqLen))
	binary.LittleEndian.PutUint32(base[4:8], protocol.WinbindCmdCheckMachineAccount)

	resp := make([]byte, 4008)
	binary.LittleEndian.PutUint32(resp[0:4], 4018) // Declared length larger than captured read
	binary.LittleEndian.PutUint32(resp[4:8], 2)

	packets := []stracePacket{
		{op: "write", data: base, line: 1},
		{op: "write", data: []byte("12749\n\x00"), line: 2},
		{op: "read", data: resp, line: 3},
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, false, false)
	if len(comparablePackets) != 2 {
		t.Fatalf("len(comparable) = %d, want 2", len(comparablePackets))
	}
	if comparablePackets[0].op != "write" || comparablePackets[0].cmd != protocol.WinbindCmdCheckMachineAccount {
		t.Fatalf("first packet = op=%s cmd=%d, want write cmd=%d", comparablePackets[0].op, comparablePackets[0].cmd, protocol.WinbindCmdCheckMachineAccount)
	}
	if comparablePackets[1].op != "read" {
		t.Fatalf("second packet op = %s, want read", comparablePackets[1].op)
	}
	if len(comparablePackets[1].data) != len(resp) {
		t.Fatalf("second packet len = %d, want %d", len(comparablePackets[1].data), len(resp))
	}
}

func TestExtractRequestAttributesCmd36GetDCNameCompat(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--getdcname=eu.example.com"}, nil)
	reqLen := 2136
	buf := make([]byte, reqLen)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(reqLen))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdGetUserEntry)
	copy(buf[280:], []byte("wbinfo\x00"))
	copy(buf[800:], []byte("eu.example.com\x00"))

	attrs := extractRequestAttributes(meta, buf)
	if got := attrs["cmd"]; got != "36 (WINBINDD_GETDCNAME)" {
		t.Fatalf("cmd = %q, want %q", got, "36 (WINBINDD_GETDCNAME)")
	}
	if got := attrs["target_domain"]; got != "\"eu.example.com\"" {
		t.Fatalf("target_domain = %q, want %q", got, "\"eu.example.com\"")
	}
}

func TestExtractResponseAttributesCmd36GetDCNamePayloadFQDN(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--getdcname=eu.example.com"}, nil)
	resp := make([]byte, 4008)
	binary.LittleEndian.PutUint32(resp[0:4], fixtureUint32(t, len(resp)))
	binary.LittleEndian.PutUint32(resp[4:8], 2)
	copy(resp[8:], []byte("LABD1-SDC19.eu.example.com\x00"))

	attrs := extractResponseAttributes(meta, resp, protocol.WinbindCmdGetUserEntry)
	if got := attrs["dc_name"]; got != "\"LABD1-SDC19.eu.example.com\"" {
		t.Fatalf("dc_name = %q, want %q", got, "\"LABD1-SDC19.eu.example.com\"")
	}
}

func TestCollectComparablePacketsCmd36GetDCNameCommandName(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--getdcname=eu.example.com"}, nil)
	reqLen := 2136
	req := make([]byte, reqLen)
	binary.LittleEndian.PutUint32(req[0:4], uint32(reqLen))
	binary.LittleEndian.PutUint32(req[4:8], protocol.WinbindCmdGetUserEntry)
	copy(req[280:], []byte("wbinfo\x00"))
	copy(req[800:], []byte("eu.example.com\x00"))

	resp := make([]byte, 4008)
	binary.LittleEndian.PutUint32(resp[0:4], fixtureUint32(t, len(resp)))
	binary.LittleEndian.PutUint32(resp[4:8], 2)
	copy(resp[8:], []byte("LABD1-SDC19.eu.example.com\x00"))

	packets := []stracePacket{
		{op: "write", data: req, line: 1},
		{op: "read", data: resp, line: 2},
	}

	comparablePackets := collectComparablePackets(meta, packets, nil, nil, false, false)
	if len(comparablePackets) != 2 {
		t.Fatalf("len(comparable) = %d, want 2", len(comparablePackets))
	}
	if got := comparablePackets[0].cmdName; got != "WINBINDD_GETDCNAME" {
		t.Fatalf("write cmdName = %q, want %q", got, "WINBINDD_GETDCNAME")
	}
	if got := comparablePackets[1].cmdName; got != "WINBINDD_GETDCNAME" {
		t.Fatalf("read cmdName = %q, want %q", got, "WINBINDD_GETDCNAME")
	}
}

func TestAppendRequestSidebandCheckMachAcc(t *testing.T) {
	reqLen := 2136
	base := make([]byte, reqLen)
	binary.LittleEndian.PutUint32(base[0:4], uint32(reqLen))
	binary.LittleEndian.PutUint32(base[4:8], protocol.WinbindCmdCheckMachineAccount)

	packets := []stracePacket{
		{op: "write", data: base, line: 1},
		{op: "write", data: []byte("7507\n\x00"), line: 2},
	}
	req, err := protocol.ParseRequest(base)
	if err != nil {
		t.Fatalf("ParseRequest failed: %v", err)
	}

	merged, consumedUntil := appendRequestSideband(traceMetadata{}, packets, 0, base, req)
	if consumedUntil != 1 {
		t.Fatalf("consumedUntil = %d, want 1", consumedUntil)
	}
	if len(merged) != reqLen+6 {
		t.Fatalf("merged length = %d, want %d", len(merged), reqLen+6)
	}
	if !bytes.Equal(merged[reqLen:], []byte("7507\n\x00")) {
		t.Fatalf("merged sideband = %q, want %q", merged[reqLen:], []byte("7507\n\x00"))
	}
}

func TestAppendRequestSidebandPingWithSIDPayload(t *testing.T) {
	reqLen := 2136
	base := make([]byte, reqLen)
	binary.LittleEndian.PutUint32(base[0:4], uint32(reqLen))
	binary.LittleEndian.PutUint32(base[4:8], protocol.WinbindCmdPing)

	payload := []byte("S-1-5-21-647557796-3002075530-702996772-7507\n\x00")
	packets := []stracePacket{
		{op: "write", data: base, line: 1},
		{op: "write", data: payload, line: 2},
	}
	req, err := protocol.ParseRequest(base)
	if err != nil {
		t.Fatalf("ParseRequest failed: %v", err)
	}

	merged, consumedUntil := appendRequestSideband(traceMetadata{}, packets, 0, base, req)
	if consumedUntil != 1 {
		t.Fatalf("consumedUntil = %d, want 1", consumedUntil)
	}
	if len(merged) != reqLen+len(payload) {
		t.Fatalf("merged length = %d, want %d", len(merged), reqLen+len(payload))
	}
	if !bytes.Equal(merged[reqLen:], payload) {
		t.Fatalf("merged sideband = %q, want %q", merged[reqLen:], payload)
	}
}

func TestAppendRequestSidebandCmd13AuthenticateWithPasswordPrefix(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--authenticate=user01"}, nil)

	reqLen := 2136
	base := make([]byte, reqLen)
	binary.LittleEndian.PutUint32(base[0:4], uint32(reqLen))
	binary.LittleEndian.PutUint32(base[4:8], protocol.WinbindCmdLookupName)
	copy(base[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], []byte("wbinfo\x00"))
	copy(base[24+protocol.WinbindFixedStringLen+40:24+protocol.WinbindFixedStringLen*2], []byte("user01\x00"))
	copy(base[24+protocol.WinbindFixedStringLen*2+40:24+protocol.WinbindFixedStringLen*3], []byte("TAIL9\x00"))

	prefix := []byte("AUTHMASK0\x00")
	packets := []stracePacket{
		{op: "write", data: base, line: 1},
		{op: "write", data: prefix, line: 2},
	}
	req, err := protocol.ParseRequest(base)
	if err != nil {
		t.Fatalf("ParseRequest failed: %v", err)
	}

	merged, consumedUntil := appendRequestSideband(meta, packets, 0, base, req)
	if consumedUntil != 1 {
		t.Fatalf("consumedUntil = %d, want 1", consumedUntil)
	}
	if len(merged) != reqLen+len(prefix) {
		t.Fatalf("merged length = %d, want %d", len(merged), reqLen+len(prefix))
	}
	if got := extractCompatCmd13AuthPassword(req, merged); got != "AUTHMASK0TAIL9" {
		t.Fatalf("extractCompatCmd13AuthPassword(merged) = %q, want %q", got, "AUTHMASK0TAIL9")
	}
	if attrs := extractRequestAttributes(meta, merged); attrs["auth_password"] != strconv.Quote("******") {
		t.Fatalf("extractRequestAttributes(meta, masked)[auth_password] = %q, want %q", attrs["auth_password"], strconv.Quote("******"))
	}
	if attrs := extractRequestAttributes(meta, merged, true); attrs["auth_password"] != strconv.Quote("AUTHMASK0TAIL9") {
		t.Fatalf("extractRequestAttributes(meta, live)[auth_password] = %q, want %q", attrs["auth_password"], strconv.Quote("AUTHMASK0TAIL9"))
	}
}

func TestExtractResponseAttributesLookupNameCompat(t *testing.T) {
	resp := make([]byte, 4008)
	binary.LittleEndian.PutUint32(resp[0:4], fixtureUint32(t, len(resp)))
	binary.LittleEndian.PutUint32(resp[4:8], 2)
	copy(resp[8:], []byte("S-1-5-21-5-7-6-7507\x00"))
	resp[8+256] = 1

	attrs := extractResponseAttributes(traceMetadata{}, resp, 22)
	if got := attrs["sid"]; got != "\"S-1-5-21-5-7-6-7507\"" {
		t.Fatalf("sid attribute = %q, want %q", got, "\"S-1-5-21-5-7-6-7507\"")
	}
	if got := attrs["account_type"]; got != "1" {
		t.Fatalf("account_type attribute = %q, want %q", got, "1")
	}
}

func TestExtractResponseAttributesLookupSIDCompat(t *testing.T) {
	resp := make([]byte, 4008)
	binary.LittleEndian.PutUint32(resp[0:4], fixtureUint32(t, len(resp)))
	binary.LittleEndian.PutUint32(resp[4:8], 2)
	copy(resp[8:], []byte("LABD\x00"))
	copy(resp[8+protocol.WinbindFixedStringLen:], []byte("user01\x00"))
	binary.LittleEndian.PutUint32(resp[8+protocol.WinbindFixedStringLen*2:8+protocol.WinbindFixedStringLen*2+4], 1)

	attrs := extractResponseAttributes(traceMetadata{}, resp, 21)
	if got := attrs["domain"]; got != "\"LABD\"" {
		t.Fatalf("domain attribute = %q, want %q", got, "\"LABD\"")
	}
	if got := attrs["name"]; got != "\"user01\"" {
		t.Fatalf("name attribute = %q, want %q", got, "\"user01\"")
	}
	if got := attrs["account_type"]; got != "1" {
		t.Fatalf("account_type attribute = %q, want %q", got, "1")
	}
}

func TestExtractResponseAttributesPingSIDToUIDExtra(t *testing.T) {
	resp := make([]byte, 4016)
	binary.LittleEndian.PutUint32(resp[0:4], fixtureUint32(t, len(resp)))
	binary.LittleEndian.PutUint32(resp[4:8], 2)
	binary.LittleEndian.PutUint32(resp[8:12], 33)
	copy(resp[4008:], []byte("U10001\n\x00"))

	attrs := extractResponseAttributes(traceMetadata{}, resp, protocol.WinbindCmdPing)
	if got := attrs["uid"]; got != "10001" {
		t.Fatalf("uid attribute = %q, want %q", got, "10001")
	}
	if got := attrs["xid_type_abbrev"]; got != "U" {
		t.Fatalf("xid_type_abbrev = %q, want %q", got, "U")
	}
	if got := attrs["xid_type"]; got != "user" {
		t.Fatalf("xid_type = %q, want %q", got, "user")
	}
	if got := attrs["xid"]; got != "10001" {
		t.Fatalf("xid = %q, want %q", got, "10001")
	}
	if got := attrs["interface_version"]; got != "" {
		t.Fatalf("interface_version = %q, want empty when UID token is present", got)
	}
}

func TestExtractResponseAttributesPingSID2XIDGroupExtra(t *testing.T) {
	resp := make([]byte, 4015)
	binary.LittleEndian.PutUint32(resp[0:4], fixtureUint32(t, len(resp)))
	binary.LittleEndian.PutUint32(resp[4:8], 2)
	binary.LittleEndian.PutUint32(resp[8:12], 33)
	copy(resp[4008:], []byte("G7001\n\x00"))

	attrs := extractResponseAttributes(traceMetadata{}, resp, protocol.WinbindCmdPing)
	if got := attrs["gid"]; got != "7001" {
		t.Fatalf("gid attribute = %q, want %q", got, "7001")
	}
	if got := attrs["xid_type_abbrev"]; got != "G" {
		t.Fatalf("xid_type_abbrev = %q, want %q", got, "G")
	}
	if got := attrs["xid_type"]; got != "group" {
		t.Fatalf("xid_type = %q, want %q", got, "group")
	}
	if got := attrs["xid"]; got != "7001" {
		t.Fatalf("xid = %q, want %q", got, "7001")
	}
}

func TestExtractResponseAttributesPamAuth(t *testing.T) {
	resp := make([]byte, 4096)
	binary.LittleEndian.PutUint32(resp[0:4], fixtureUint32(t, len(resp)))
	binary.LittleEndian.PutUint32(resp[4:8], 2)
	binary.LittleEndian.PutUint32(resp[8:12], 0)
	copy(resp[12:12+protocol.WinbindFixedStringLen], []byte("NT_STATUS_OK\x00"))
	copy(resp[12+protocol.WinbindFixedStringLen:12+protocol.WinbindFixedStringLen*2], []byte("The operation completed successfully.\x00"))
	copy(resp[700:700+18], []byte("FILE:/tmp/krb5cc_0\x00"))
	copy(resp[4008:], []byte("0x00001AB1:0x00000007\nS-1-5-21-5-7-6-7507:0x20000007\n\x00"))

	attrs := extractResponseAttributes(traceMetadata{}, resp, protocol.WinbindCmdPAMAuth)
	if got := attrs["pam_error"]; got != "0" {
		t.Fatalf("pam_error = %q, want %q", got, "0")
	}
	if got := attrs["nt_status"]; got != strconv.Quote("NT_STATUS_OK") {
		t.Fatalf("nt_status = %q, want %q", got, strconv.Quote("NT_STATUS_OK"))
	}
	if got := attrs["pam_message"]; got != strconv.Quote("The operation completed successfully.") {
		t.Fatalf("pam_message = %q, want %q", got, strconv.Quote("The operation completed successfully."))
	}
	if got := attrs["pam_extra_entries"]; got != "2" {
		t.Fatalf("pam_extra_entries = %q, want %q", got, "2")
	}
	if got := attrs["pam_extra_attr_counts"]; got != "[0x00000007=1, 0x20000007=1]" {
		t.Fatalf("pam_extra_attr_counts = %q, want %q", got, "[0x00000007=1, 0x20000007=1]")
	}
	decodedSample := attrs["pam_extra_decoded_sample"]
	if !strings.Contains(decodedSample, "RID 0x00001AB1 (6833)") {
		t.Fatalf("pam_extra_decoded_sample missing RID decode: %q", decodedSample)
	}
	if !strings.Contains(decodedSample, "RESOURCE") {
		t.Fatalf("pam_extra_decoded_sample missing RESOURCE flag decode: %q", decodedSample)
	}
	if got := attrs["pam_data_nonzero_regions"]; got != "3" {
		t.Fatalf("pam_data_nonzero_regions = %q, want %q", got, "3")
	}
	if got := attrs["pam_data_tail_nonzero_regions"]; got != "1" {
		t.Fatalf("pam_data_tail_nonzero_regions = %q, want %q", got, "1")
	}
}

func TestFindNonZeroRegions(t *testing.T) {
	payload := []byte{0x00, 'A', 'B', 0x00, 0x01, 0x02, 0x00, 0x00, 'x'}
	regions := findNonZeroRegions(payload, 0)
	if len(regions) != 3 {
		t.Fatalf("region count = %d, want 3", len(regions))
	}
	if regions[0].offset != 1 || string(regions[0].data) != "AB" {
		t.Fatalf("region[0] = offset %d data %q, want offset 1 data %q", regions[0].offset, string(regions[0].data), "AB")
	}
	if regions[1].offset != 4 || !bytes.Equal(regions[1].data, []byte{0x01, 0x02}) {
		t.Fatalf("region[1] = offset %d data %x, want offset 4 data 0102", regions[1].offset, regions[1].data)
	}
	if regions[2].offset != 8 || string(regions[2].data) != "x" {
		t.Fatalf("region[2] = offset %d data %q, want offset 8 data %q", regions[2].offset, string(regions[2].data), "x")
	}
}

func TestDescribePamAuthDataRegion(t *testing.T) {
	if got := describePamAuthDataRegion([]byte("FILE:/tmp/krb5cc_0")); !strings.Contains(got, "text=") {
		t.Fatalf("text region decode missing text= prefix: %q", got)
	}
	if got := describePamAuthDataRegion([]byte{0x01, 0x00, 0x00, 0x00}); !strings.Contains(got, "u32le=[0x00000001]") {
		t.Fatalf("binary region decode missing u32 list: %q", got)
	}
}

func TestPamAuthFieldForOffset(t *testing.T) {
	field, ok := pamAuthFieldForOffset(920)
	if !ok {
		t.Fatalf("pamAuthFieldForOffset(920) not found")
	}
	if field.name != "auth.info3.dom_sid" {
		t.Fatalf("field.name = %q, want %q", field.name, "auth.info3.dom_sid")
	}

	field, ok = pamAuthFieldForOffset(3224)
	if !ok {
		t.Fatalf("pamAuthFieldForOffset(3224) not found")
	}
	if field.name != "auth.info6.dns_domainname" {
		t.Fatalf("field.name = %q, want %q", field.name, "auth.info6.dns_domainname")
	}
}

func TestDescribePamAuthFieldValue(t *testing.T) {
	payload := make([]byte, 4000)
	copy(payload[920:920+protocol.WinbindFixedStringLen], []byte("S-1-5-21-5-7-6\x00"))
	binary.LittleEndian.PutUint32(payload[900:904], 513)

	field, ok := pamAuthFieldForOffset(920)
	if !ok {
		t.Fatalf("pamAuthFieldForOffset(920) not found")
	}
	if got := describePamAuthFieldValue(payload, field); !strings.Contains(got, "S-1-5-21-5-7-6") {
		t.Fatalf("describePamAuthFieldValue() = %q, want dom_sid text", got)
	}

	field, ok = pamAuthFieldForOffset(900)
	if !ok {
		t.Fatalf("pamAuthFieldForOffset(900) not found")
	}
	if got := describePamAuthFieldValue(payload, field); !strings.Contains(got, "u32=513") {
		t.Fatalf("describePamAuthFieldValue() = %q, want u32=513", got)
	}
}
