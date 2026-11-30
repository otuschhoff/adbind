package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/testutil"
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

func TestParseXIDToken(t *testing.T) {
	kind, id, ok := parseXIDToken("g7001")
	if !ok {
		t.Fatalf("parseXIDToken returned ok=false")
	}
	if kind != 'G' || id != 7001 {
		t.Fatalf("parseXIDToken = (%c,%d), want (G,7001)", kind, id)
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

func TestAllowInterfaceVersionOnlyVariation_AllowsVersionDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	binary.LittleEndian.PutUint32(ref[8:12], 32)

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[8:12], 33)

	ok, note := allowInterfaceVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdInterfaceVersion, ref, live)
	if !ok {
		t.Fatalf("allowInterfaceVersionOnlyVariation(traceMetadata{}, ) = false, want true")
	}
	if !strings.Contains(note, "interface_version differs") {
		t.Fatalf("note = %q, want interface_version message", note)
	}
}

func TestAllowInterfaceVersionOnlyVariation_AllowsVersionDiffForNullCmd(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	binary.LittleEndian.PutUint32(ref[8:12], 31)

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[8:12], 33)

	ok, note := allowInterfaceVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdNull, ref, live)
	if !ok {
		t.Fatalf("allowInterfaceVersionOnlyVariation(traceMetadata{}, WINBINDD_NULL) = false, want true")
	}
	if !strings.Contains(note, "interface_version differs") {
		t.Fatalf("note = %q, want interface_version message", note)
	}
}

func TestAllowInterfaceVersionOnlyVariation_RejectsOtherFieldDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	binary.LittleEndian.PutUint32(ref[8:12], 32)

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[8:12], 33)
	binary.LittleEndian.PutUint32(live[4:8], 3)

	ok, _ := allowInterfaceVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdInterfaceVersionQuery, ref, live)
	if ok {
		t.Fatalf("allowInterfaceVersionOnlyVariation(traceMetadata{}, ) = true, want false when struct_version differs")
	}
}

func TestAllowInterfaceVersionOnlyVariation_RejectsNonInterfaceCmd(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	binary.LittleEndian.PutUint32(ref[8:12], 32)

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[8:12], 33)

	ok, _ := allowInterfaceVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdGetUserByUID, ref, live)
	if ok {
		t.Fatalf("allowInterfaceVersionOnlyVariation(traceMetadata{}, ) = true, want false for non-interface-version cmd")
	}
}

func TestAllowInfoVersionOnlyVariation_AllowsVersionDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	ref[8] = '\\'
	copy(ref[9:], []byte("4.22.6\x00"))

	live := make([]byte, len(ref))
	copy(live, ref)
	copy(live[9:], []byte("adbind-dev\x00"))

	ok, note := allowInfoVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdInfo, ref, live)
	if !ok {
		t.Fatalf("allowInfoVersionOnlyVariation(traceMetadata{}, ) = false, want true")
	}
	if !strings.Contains(note, "cmd33 version differs") {
		t.Fatalf("note = %q, want cmd33 version message", note)
	}
}

func TestAllowInfoVersionOnlyVariation_RejectsOtherFieldDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	ref[8] = '\\'
	copy(ref[9:], []byte("4.22.6\x00"))

	live := make([]byte, len(ref))
	copy(live, ref)
	copy(live[9:], []byte("adbind-dev\x00"))
	live[8] = '/'

	ok, _ := allowInfoVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdInfo, ref, live)
	if ok {
		t.Fatalf("allowInfoVersionOnlyVariation(traceMetadata{}, ) = true, want false when non-version fields differ")
	}
}

func TestAllowInfoVersionOnlyVariation_RejectsNonInfoCmd(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	ref[8] = '\\'
	copy(ref[9:], []byte("4.22.6\x00"))

	live := make([]byte, len(ref))
	copy(live, ref)
	copy(live[9:], []byte("adbind-dev\x00"))

	ok, _ := allowInfoVersionOnlyVariation(traceMetadata{}, protocol.WinbindCmdGetUserByName, ref, live)
	if ok {
		t.Fatalf("allowInfoVersionOnlyVariation(traceMetadata{}, ) = true, want false for non-cmd33")
	}
}

func TestAllowLookupNameNotFoundStructVersionVariation_AllowsStructVersionOnlyDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 0)
	ref[8+256] = 0

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[4:8], 2)

	ok, note := allowLookupNameNotFoundStructVersionVariation(traceMetadata{}, protocol.WinbindCmdLookupName, ref, live)
	if !ok {
		t.Fatalf("allowLookupNameNotFoundStructVersionVariation(traceMetadata{}, ) = false, want true")
	}
	if !strings.Contains(note, "cmd22 not-found struct_version differs") || !strings.Contains(note, "continuing") {
		t.Fatalf("note = %q, want cmd22 not-found continuation message", note)
	}
}

func TestAllowLookupNameNotFoundStructVersionVariation_RejectsFoundResponse(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 0)
	ref[8+256] = 1

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[4:8], 2)

	ok, _ := allowLookupNameNotFoundStructVersionVariation(traceMetadata{}, protocol.WinbindCmdLookupName, ref, live)
	if ok {
		t.Fatalf("allowLookupNameNotFoundStructVersionVariation(traceMetadata{}, ) = true, want false for found response")
	}
}

func TestAllowLookupNameNotFoundStructVersionVariation_RejectsOtherPayloadDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 0)
	ref[8+256] = 0

	live := make([]byte, len(ref))
	copy(live, ref)
	binary.LittleEndian.PutUint32(live[4:8], 2)
	live[8+128] = 1

	ok, _ := allowLookupNameNotFoundStructVersionVariation(traceMetadata{}, protocol.WinbindCmdLookupName, ref, live)
	if ok {
		t.Fatalf("allowLookupNameNotFoundStructVersionVariation(traceMetadata{}, ) = true, want false when non-struct bytes differ")
	}
}

func TestAllowCmd43ResponseMismatch_AllowsAndSummarizes(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	copy(ref[8:], []byte("LABD1-TL1\x00"))

	live := make([]byte, len(ref))
	copy(live, ref)
	for i := 8; i < 16; i++ {
		live[i] = 0
	}

	ok, note := allowCmd43ResponseMismatch(traceMetadata{}, protocol.WinbindCmdAllocateUID, ref, live)
	if !ok {
		t.Fatalf("allowCmd43ResponseMismatch(traceMetadata{}, ) = false, want true")
	}
	if !strings.Contains(note, "cmd43 response differs") || !strings.Contains(note, "continuing") {
		t.Fatalf("note = %q, want cmd43 one-line continuation message", note)
	}
	if !strings.Contains(note, `ref_netbios="LABD1-TL1"`) || !strings.Contains(note, `live_netbios=""`) {
		t.Fatalf("note = %q, want ref/live netbios names", note)
	}
}

func TestAllowCmd43ResponseMismatch_RejectsNonCmd43(t *testing.T) {
	ref := []byte{1, 2, 3}
	live := []byte{1, 9, 3}

	ok, _ := allowCmd43ResponseMismatch(traceMetadata{}, protocol.WinbindCmdNetBIOSName, ref, live)
	if ok {
		t.Fatalf("allowCmd43ResponseMismatch(traceMetadata{}, ) = true, want false for non-cmd43")
	}
}

func TestAllowDomainInfoDNSCaseOnlyVariation_AllowsCaseOnlyDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	copy(ref[8:], []byte("LABD\x00"))
	copy(ref[8+256:], []byte("eu.example.com\x00"))
	copy(ref[8+512:], []byte("S-1-5-21-647557796-3002075530-702996772\x00"))
	ref[8+768] = 1
	ref[8+769] = 1
	ref[8+770] = 1

	live := make([]byte, len(ref))
	copy(live, ref)
	copy(live[8+256:], []byte("EU.EXAMPLE.COM\x00"))

	ok, note := allowDomainInfoDNSCaseOnlyVariation(traceMetadata{}, protocol.WinbindCmdDomainInfo, ref, live)
	if !ok {
		t.Fatalf("allowDomainInfoDNSCaseOnlyVariation(traceMetadata{}, ) = false, want true")
	}
	if !strings.Contains(note, "cmd35 dns_domain differs only in case") || !strings.Contains(note, "continuing") {
		t.Fatalf("note = %q, want cmd35 case-only continuation message", note)
	}
	if !strings.Contains(note, `ref_dns_domain="eu.example.com"`) || !strings.Contains(note, `live_dns_domain="EU.EXAMPLE.COM"`) {
		t.Fatalf("note = %q, want ref/live dns domain values", note)
	}
}

func TestAllowDomainInfoDNSCaseOnlyVariation_RejectsOtherFieldDiff(t *testing.T) {
	ref := make([]byte, 4008)
	binary.LittleEndian.PutUint32(ref[0:4], fixtureUint32(t, len(ref)))
	binary.LittleEndian.PutUint32(ref[4:8], 2)
	copy(ref[8:], []byte("LABD\x00"))
	copy(ref[8+256:], []byte("eu.example.com\x00"))
	copy(ref[8+512:], []byte("S-1-5-21-647557796-3002075530-702996772\x00"))
	ref[8+768] = 1
	ref[8+769] = 1
	ref[8+770] = 1

	live := make([]byte, len(ref))
	copy(live, ref)
	copy(live[8+256:], []byte("EU.EXAMPLE.COM\x00"))
	copy(live[8+512:], []byte("S-1-5-21-5-7-6\x00"))

	ok, _ := allowDomainInfoDNSCaseOnlyVariation(traceMetadata{}, protocol.WinbindCmdDomainInfo, ref, live)
	if ok {
		t.Fatalf("allowDomainInfoDNSCaseOnlyVariation(traceMetadata{}, ) = true, want false when SID differs")
	}
}

func TestAllowDomainInfoDNSCaseOnlyVariation_RejectsNonCmd35(t *testing.T) {
	ref := []byte{1, 2, 3}
	live := []byte{1, 9, 3}

	ok, _ := allowDomainInfoDNSCaseOnlyVariation(traceMetadata{}, protocol.WinbindCmdInfo, ref, live)
	if ok {
		t.Fatalf("allowDomainInfoDNSCaseOnlyVariation(traceMetadata{}, ) = true, want false for non-cmd35")
	}
}

func TestParseSID2XIDFromWbinfoSAndYReferenceStraces(t *testing.T) {
	tests := []struct {
		name       string
		folder     string
		wantAbbrev string
		wantID     string
		wantType   string
	}{
		{name: "wbinfo -S user", folder: "wbinfo-S", wantAbbrev: "U", wantID: "10001", wantType: "user"},
		{name: "wbinfo -Y group", folder: "wbinfo-Y", wantAbbrev: "G", wantID: "7001", wantType: "group"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stracePath := syntheticReferenceTrace(t, tt.folder)
			_, packets, err := parseStrace(t.Context(), stracePath)
			if err != nil {
				t.Fatalf("parseStrace failed: %v", err)
			}

			comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
			respData, found := findSID2XIDResponse(comparablePackets)
			if !found {
				t.Fatalf("SID2XID response packet not found in %s", stracePath)
			}

			attrs := extractResponseAttributes(traceMetadata{}, respData, protocol.WinbindCmdPing)
			if got := attrs["xid_type_abbrev"]; got != tt.wantAbbrev {
				t.Fatalf("xid_type_abbrev = %q, want %q", got, tt.wantAbbrev)
			}
			if got := attrs["xid"]; got != tt.wantID {
				t.Fatalf("xid = %q, want %q", got, tt.wantID)
			}
			if got := attrs["xid_type"]; got != tt.wantType {
				t.Fatalf("xid_type = %q, want %q", got, tt.wantType)
			}
		})
	}
}

func TestReadWinbindResponseReadsDeclaredLength(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		if err := errors.Join(client.Close(), server.Close()); err != nil {
			t.Errorf("close response test pipe: %v", err)
		}
	})

	fixtureErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 4010)
		binary.LittleEndian.PutUint32(buf[0:4], 4010)
		binary.LittleEndian.PutUint32(buf[4:8], 2)
		buf[4008] = 0x0a
		for _, chunk := range [][]byte{buf[:8], buf[8:4008], buf[4008:]} {
			if _, err := writeFull(server, chunk); err != nil {
				fixtureErr <- errors.Join(err, server.Close())
				return
			}
		}
		fixtureErr <- server.Close()
	}()

	resp, err := readWinbindResponse(client)
	if err != nil {
		t.Fatalf("readWinbindResponse() returned error: %v", err)
	}
	if len(resp) != 4010 {
		t.Fatalf("readWinbindResponse() length = %d, want 4010", len(resp))
	}
	if got := binary.LittleEndian.Uint32(resp[0:4]); got != 4010 {
		t.Fatalf("readWinbindResponse() header length = %d, want 4010", got)
	}
	if got := binary.LittleEndian.Uint32(resp[4:8]); got != 2 {
		t.Fatalf("readWinbindResponse() structVersion = %d, want 2", got)
	}
	if resp[4008] != 0x0a {
		t.Fatalf("readWinbindResponse() extra byte = 0x%02x, want 0x0a", resp[4008])
	}
	if err := <-fixtureErr; err != nil {
		t.Fatalf("write response test fixture: %v", err)
	}
}

func TestWriteWinbindRequestSplitsTrailingSideband(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		if err := errors.Join(client.Close(), server.Close()); err != nil {
			t.Errorf("close request test pipe: %v", err)
		}
	})

	recorder := &recordingConn{Conn: client}
	raw := make([]byte, 2128+46)
	binary.LittleEndian.PutUint32(raw[0:4], 2128)
	binary.LittleEndian.PutUint32(raw[4:8], protocol.WinbindCmdPing)
	copy(raw[2128:], []byte("S-1-5-21-647557796-3002075530-702996772-12749"))

	done := make(chan error, 1)
	go func() {
		done <- writeWinbindRequest(recorder, raw)
		_ = recorder.Close()
	}()

	declared := make([]byte, 2128)
	if _, err := io.ReadFull(server, declared); err != nil {
		t.Fatalf("failed to read declared request bytes: %v", err)
	}
	sideband := make([]byte, 46)
	if _, err := io.ReadFull(server, sideband); err != nil {
		t.Fatalf("failed to read sideband bytes: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(recorder.writes) != 2 {
		t.Fatalf("writeWinbindRequest() writes = %d, want 2", len(recorder.writes))
	}
	if !bytes.Equal(recorder.writes[0], raw[:2128]) {
		t.Fatalf("writeWinbindRequest() first write mismatch")
	}
	if !bytes.Equal(recorder.writes[1], raw[2128:]) {
		t.Fatalf("writeWinbindRequest() sideband write mismatch")
	}
}

func findSID2XIDResponse(packets []comparePacket) ([]byte, bool) {
	for i := 0; i+1 < len(packets); i++ {
		if packets[i].op != "write" || packets[i].cmd != protocol.WinbindCmdPing {
			continue
		}
		if packets[i+1].op != "read" {
			continue
		}
		_, extra := splitResponsePayload(packets[i+1].data)
		if _, _, ok := parseSID2XIDExtra(extra); ok {
			return packets[i+1].data, true
		}
	}
	return nil, false
}

func makeRequestWithCmdAndUser(cmd uint32, user string) []byte {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(requestSize))
	binary.LittleEndian.PutUint32(buf[4:8], cmd)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], []byte(user+"\x00"))
	return buf
}

func TestCmd43NameToSidCompatCommandNames(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "-n", "DOMAIN\\user"}, nil)

	var req protocol.WinbinddRequest
	req.Cmd = protocol.WinbindCmdAllocateUID
	copy(req.Agent[:], []byte("wbinfo\x00"))

	if got := commandNameForRequest(meta, &req, nil); got != "WINBINDD_NETBIOS_NAME" {
		t.Fatalf("commandNameForRequest(meta, ) = %q, want %q", got, "WINBINDD_NETBIOS_NAME")
	}
	if got := commandNameForResponse(meta, protocol.WinbindCmdAllocateUID, nil); got != "WINBINDD_NETBIOS_NAME" {
		t.Fatalf("commandNameForResponse(meta, ) = %q, want %q", got, "WINBINDD_NETBIOS_NAME")
	}
	if got := resolveEffectiveResponseCmd(meta, protocol.WinbindCmdAllocateUID, "WINBINDD_NETBIOS_NAME"); got != protocol.WinbindCmdNetBIOSName {
		t.Fatalf("resolveEffectiveResponseCmd(meta, ) = %d, want %d", got, protocol.WinbindCmdNetBIOSName)
	}
}

func TestRemapRequestForLiveCompatCmd43NameToSid(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "-n", "DOMAIN\\user"}, nil)

	raw := makeRequestWithCmdAndUser(protocol.WinbindCmdAllocateUID, "wbinfo")
	remapped := remapRequestForLiveCompat(meta, raw)

	if got := binary.LittleEndian.Uint32(raw[4:8]); got != protocol.WinbindCmdAllocateUID {
		t.Fatalf("original cmd modified to %d, want %d", got, protocol.WinbindCmdAllocateUID)
	}
	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdNetBIOSName {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdNetBIOSName)
	}
}

func TestRemapRequestForLiveCompatCmd43NonNameToSidUnchanged(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "-S", "S-1-5-21-5-7-6-1000"}, nil)

	raw := makeRequestWithCmdAndUser(protocol.WinbindCmdAllocateUID, "wbinfo")
	remapped := remapRequestForLiveCompat(meta, raw)

	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdAllocateUID {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdAllocateUID)
	}
}

func TestCmd13AuthenticateCompatCommandNames(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--authenticate=user01"}, nil)

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("user01\x00"))
	copy(req.AgentExtra[40:], []byte("TAIL9\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])

	if got := commandNameForRequest(meta, &req, buf); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForRequest(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
	if got := commandNameForResponse(meta, protocol.WinbindCmdLookupName, nil); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForResponse(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
	if got := resolveEffectiveResponseCmd(meta, protocol.WinbindCmdLookupName, "WINBINDD_PAM_AUTH"); got != protocol.WinbindCmdPAMAuth {
		t.Fatalf("resolveEffectiveResponseCmd(meta, ) = %d, want %d", got, protocol.WinbindCmdPAMAuth)
	}
}

func TestRemapRequestForLiveCompatCmd13Authenticate(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--authenticate=user01"}, nil)

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(requestSize))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdLookupName)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], []byte("wbinfo\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen+40:24+protocol.WinbindFixedStringLen*2], []byte("user01\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen*2+40:24+protocol.WinbindFixedStringLen*3], []byte("TAIL9\x00"))

	remapped := remapRequestForLiveCompat(meta, buf)

	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdPAMAuth {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdPAMAuth)
	}

	req, err := protocol.ParseRequest(remapped)
	if err != nil {
		t.Fatalf("ParseRequest(remapped) failed: %v", err)
	}
	if got := protocol.ExtractString(req.Agent[40:]); got != "user01" {
		t.Fatalf("agent username = %q, want %q", got, "user01")
	}
	if got := protocol.ExtractString(req.Data[:]); got != "TAIL9" {
		t.Fatalf("data password tail = %q, want %q", got, "TAIL9")
	}
}

func TestCmd13Krb5AuthCompatCommandNames(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--krb5auth=user01"}, nil)

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("user01\x00"))
	copy(req.AgentExtra[40:], []byte("00001\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])

	if got := commandNameForRequest(meta, &req, buf); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForRequest(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
	if got := commandNameForResponse(meta, protocol.WinbindCmdLookupName, nil); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForResponse(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
}

func TestRemapRequestForLiveCompatCmd13Krb5Auth(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--krb5auth=user01"}, nil)

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(requestSize))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdLookupName)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], []byte("wbinfo\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen+40:24+protocol.WinbindFixedStringLen*2], []byte("user01\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen*2+40:24+protocol.WinbindFixedStringLen*3], []byte("00001\x00"))

	remapped := remapRequestForLiveCompat(meta, buf)

	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdPAMAuth {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdPAMAuth)
	}

	req, err := protocol.ParseRequest(remapped)
	if err != nil {
		t.Fatalf("ParseRequest(remapped) failed: %v", err)
	}
	if got := protocol.ExtractString(req.Data[:]); got != "00001" {
		t.Fatalf("data remap token = %q, want %q", got, "00001")
	}
}

func TestCmd13PamLogonCompatCommandNames(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--pam-logon=user01"}, nil)

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("user01\x00"))
	copy(req.AgentExtra[40:], []byte("00001\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])

	if got := commandNameForRequest(meta, &req, buf); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForRequest(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
	if got := commandNameForResponse(meta, protocol.WinbindCmdLookupName, nil); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForResponse(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
}

func TestRemapRequestForLiveCompatCmd13PamLogon(t *testing.T) {
	meta := recordingMetadata([]string{"wbinfo", "--pam-logon=user01"}, nil)

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(requestSize))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdLookupName)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], []byte("wbinfo\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen+40:24+protocol.WinbindFixedStringLen*2], []byte("user01\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen*2+40:24+protocol.WinbindFixedStringLen*3], []byte("00001\x00"))

	remapped := remapRequestForLiveCompat(meta, buf)

	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdPAMAuth {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdPAMAuth)
	}

	req, err := protocol.ParseRequest(remapped)
	if err != nil {
		t.Fatalf("ParseRequest(remapped) failed: %v", err)
	}
	if got := protocol.ExtractString(req.Data[:]); got != "00001" {
		t.Fatalf("data remap token = %q, want %q", got, "00001")
	}
}

func TestCmd13PamWinbindCompatCommandNames(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("PAM_WINBIND[sudo]\x00"))
	copy(req.Agent[40:], []byte("user01\x00"))
	copy(req.AgentExtra[40:], []byte("3049\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])

	if got := commandNameForRequest(traceMetadata{}, &req, buf); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForRequest(traceMetadata{}, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
	if got := extractRequestAttributes(traceMetadata{}, buf)["auth_username"]; got != "\"user01\"" {
		t.Fatalf("auth_username = %q, want %q", got, "\"user01\"")
	}
}

func TestRemapRequestForLiveCompatCmd13PamWinbind(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(requestSize))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdLookupName)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], []byte("PAM_WINBIND[sudo]\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen+40:24+protocol.WinbindFixedStringLen*2], []byte("user01\x00"))
	copy(buf[24+protocol.WinbindFixedStringLen*2+40:24+protocol.WinbindFixedStringLen*3], []byte("3049\x00"))

	remapped := remapRequestForLiveCompat(traceMetadata{}, buf)

	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdPAMAuth {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdPAMAuth)
	}

	req, err := protocol.ParseRequest(remapped)
	if err != nil {
		t.Fatalf("ParseRequest(remapped) failed: %v", err)
	}
	if got := protocol.ExtractString(req.Agent[40:]); got != "user01" {
		t.Fatalf("agent username = %q, want %q", got, "user01")
	}
	if got := protocol.ExtractString(req.Data[:]); got != "3049" {
		t.Fatalf("data remap token = %q, want %q", got, "3049")
	}
}

func TestCmd13Proto31AlwaysPamAuthCommandName(t *testing.T) {
	meta := traceMetadata{version: 31}

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("wbinfo\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])

	if got := commandNameForRequest(meta, &req, buf); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForRequest(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
	if got := commandNameForResponse(meta, protocol.WinbindCmdLookupName, nil); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("commandNameForResponse(meta, ) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
}

func TestRemapRequestForLiveCompatCmd13Proto31AlwaysPamAuth(t *testing.T) {
	meta := traceMetadata{version: 31}

	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(requestSize))
	binary.LittleEndian.PutUint32(buf[4:8], protocol.WinbindCmdLookupName)
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], []byte("wbinfo\x00"))

	remapped := remapRequestForLiveCompat(meta, buf)

	if got := binary.LittleEndian.Uint32(remapped[4:8]); got != protocol.WinbindCmdPAMAuth {
		t.Fatalf("remapped cmd = %d, want %d", got, protocol.WinbindCmdPAMAuth)
	}
}

func TestExtractCompatCmd13AuthPasswordPrefixPlusTail(t *testing.T) {
	var req protocol.WinbinddRequest
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("user01\x00"))
	protocol.SetString(req.Data[:], "AUTHMASK0")
	copy(req.AgentExtra[40:], []byte("TAIL9\x00"))

	if got := extractCompatCmd13AuthPassword(&req, nil); got != "AUTHMASK0TAIL9" {
		t.Fatalf("extractCompatCmd13AuthPassword() = %q, want %q", got, "AUTHMASK0TAIL9")
	}
}

func TestExtractCompatCmd13AuthPasswordFromAgentExtraOffset32(t *testing.T) {
	var req protocol.WinbinddRequest
	req.Cmd = protocol.WinbindCmdLookupName
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("user01\x00"))
	copy(req.AgentExtra[32:], []byte("AUTHMASK00001\x00"))

	if got := extractCompatCmd13AuthPassword(&req, nil); got != "AUTHMASK00001" {
		t.Fatalf("extractCompatCmd13AuthPassword() = %q, want %q", got, "AUTHMASK00001")
	}
}

func TestExtractRequestAttributesGetPwSidCompat(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = compatWinbinddGetPwSid
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("S-1-5-21-5-7-6-7507\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	binary.LittleEndian.PutUint32(buf[8:12], req.OrigCmd)
	binary.LittleEndian.PutUint32(buf[12:16], req.Pid)
	binary.LittleEndian.PutUint32(buf[16:20], req.Flags)
	binary.LittleEndian.PutUint32(buf[20:24], req.ExtraLen)
	copy(buf[24:24+protocol.WinbindFixedStringLen], req.Domain[:])
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3:24+protocol.WinbindFixedStringLen*3+4], req.UID)
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3+4:24+protocol.WinbindFixedStringLen*3+8], req.GID)
	copy(buf[24+protocol.WinbindFixedStringLen*3+8:], req.Data[:])

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["cmd"]; got != "3 (WINBINDD_GETPWSID)" {
		t.Fatalf("cmd attribute = %q, want %q", got, "3 (WINBINDD_GETPWSID)")
	}
	if got := attrs["target_sid"]; got != "\"S-1-5-21-5-7-6-7507\"" {
		t.Fatalf("target_sid attribute = %q, want %q", got, "\"S-1-5-21-5-7-6-7507\"")
	}
	if got := commandNameForResponse(traceMetadata{}, compatWinbinddGetPwSid, nil); got != "WINBINDD_GETPWSID" {
		t.Fatalf("commandNameForResponse(traceMetadata{}, ) = %q, want %q", got, "WINBINDD_GETPWSID")
	}
}

func TestExtractRequestAttributesLookupSIDCompat(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = compatWinbinddLookupSid
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[32:], []byte("S-1-5-21-5-7-6-7507\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	binary.LittleEndian.PutUint32(buf[8:12], req.OrigCmd)
	binary.LittleEndian.PutUint32(buf[12:16], req.Pid)
	binary.LittleEndian.PutUint32(buf[16:20], req.Flags)
	binary.LittleEndian.PutUint32(buf[20:24], req.ExtraLen)
	copy(buf[24:24+protocol.WinbindFixedStringLen], req.Domain[:])
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3:24+protocol.WinbindFixedStringLen*3+4], req.UID)
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3+4:24+protocol.WinbindFixedStringLen*3+8], req.GID)
	copy(buf[24+protocol.WinbindFixedStringLen*3+8:], req.Data[:])

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["cmd"]; got != "21 (WINBINDD_LOOKUPSID)" {
		t.Fatalf("cmd attribute = %q, want %q", got, "21 (WINBINDD_LOOKUPSID)")
	}
	if got := attrs["target_sid"]; got != strconv.Quote("S-1-5-21-5-7-6-7507") {
		t.Fatalf("target_sid attribute = %q, want %q", got, strconv.Quote("S-1-5-21-5-7-6-7507"))
	}
	if _, ok := attrs["agent_lookup"]; ok {
		t.Fatalf("agent_lookup attribute unexpectedly present: %q", attrs["agent_lookup"])
	}
}

func TestExtractRequestAttributesGetUserSIDsCompat(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = compatWinbinddGetUserSIDs
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("S-1-5-21-5-7-6-7507\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	binary.LittleEndian.PutUint32(buf[8:12], req.OrigCmd)
	binary.LittleEndian.PutUint32(buf[12:16], req.Pid)
	binary.LittleEndian.PutUint32(buf[16:20], req.Flags)
	binary.LittleEndian.PutUint32(buf[20:24], req.ExtraLen)
	copy(buf[24:24+protocol.WinbindFixedStringLen], req.Domain[:])
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3:24+protocol.WinbindFixedStringLen*3+4], req.UID)
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3+4:24+protocol.WinbindFixedStringLen*3+8], req.GID)
	copy(buf[24+protocol.WinbindFixedStringLen*3+8:], req.Data[:])

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["cmd"]; got != "44 (WINBINDD_GETUSERSIDS)" {
		t.Fatalf("cmd attribute = %q, want %q", got, "44 (WINBINDD_GETUSERSIDS)")
	}
	if got := attrs["target_sid"]; got != "\"S-1-5-21-5-7-6-7507\"" {
		t.Fatalf("target_sid attribute = %q, want %q", got, "\"S-1-5-21-5-7-6-7507\"")
	}
	if got := commandNameForResponse(traceMetadata{}, compatWinbinddGetUserSIDs, nil); got != "WINBINDD_GETUSERSIDS" {
		t.Fatalf("commandNameForResponse(traceMetadata{}, ) = %q, want %q", got, "WINBINDD_GETUSERSIDS")
	}
}

func TestExtractRequestAttributesGetUserDomGroupsCompat(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = compatWinbinddGetUserDomGroups
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("S-1-5-21-5-7-6-7507\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	binary.LittleEndian.PutUint32(buf[8:12], req.OrigCmd)
	binary.LittleEndian.PutUint32(buf[12:16], req.Pid)
	binary.LittleEndian.PutUint32(buf[16:20], req.Flags)
	binary.LittleEndian.PutUint32(buf[20:24], req.ExtraLen)
	copy(buf[24:24+protocol.WinbindFixedStringLen], req.Domain[:])
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3:24+protocol.WinbindFixedStringLen*3+4], req.UID)
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3+4:24+protocol.WinbindFixedStringLen*3+8], req.GID)
	copy(buf[24+protocol.WinbindFixedStringLen*3+8:], req.Data[:])

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["cmd"]; got != "45 (WINBINDD_GETUSERDOMGROUPS)" {
		t.Fatalf("cmd attribute = %q, want %q", got, "45 (WINBINDD_GETUSERDOMGROUPS)")
	}
	if got := attrs["target_sid"]; got != "\"S-1-5-21-5-7-6-7507\"" {
		t.Fatalf("target_sid attribute = %q, want %q", got, "\"S-1-5-21-5-7-6-7507\"")
	}
	if got := commandNameForResponse(traceMetadata{}, compatWinbinddGetUserDomGroups, nil); got != "WINBINDD_GETUSERDOMGROUPS" {
		t.Fatalf("commandNameForResponse(traceMetadata{}, ) = %q, want %q", got, "WINBINDD_GETUSERDOMGROUPS")
	}
}

func TestExtractRequestAttributesGetSidAliasesCompat(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = compatWinbinddGetSidAliases
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("S-1-5-21-5-7-6-7507\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	binary.LittleEndian.PutUint32(buf[8:12], req.OrigCmd)
	binary.LittleEndian.PutUint32(buf[12:16], req.Pid)
	binary.LittleEndian.PutUint32(buf[16:20], req.Flags)
	binary.LittleEndian.PutUint32(buf[20:24], req.ExtraLen)
	copy(buf[24:24+protocol.WinbindFixedStringLen], req.Domain[:])
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3:24+protocol.WinbindFixedStringLen*3+4], req.UID)
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3+4:24+protocol.WinbindFixedStringLen*3+8], req.GID)
	copy(buf[24+protocol.WinbindFixedStringLen*3+8:], req.Data[:])

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["cmd"]; got != "46 (WINBINDD_GETSIDALIASES)" {
		t.Fatalf("cmd attribute = %q, want %q", got, "46 (WINBINDD_GETSIDALIASES)")
	}
	if got := attrs["target_sid"]; got != "\"S-1-5-21-5-7-6-7507\"" {
		t.Fatalf("target_sid attribute = %q, want %q", got, "\"S-1-5-21-5-7-6-7507\"")
	}
	if got := commandNameForResponse(traceMetadata{}, compatWinbinddGetSidAliases, nil); got != "WINBINDD_GETSIDALIASES" {
		t.Fatalf("commandNameForResponse(traceMetadata{}, ) = %q, want %q", got, "WINBINDD_GETSIDALIASES")
	}
}

func TestExtractRequestAttributesGetSidAliasesCompatRaw47(t *testing.T) {
	const requestSize = 24 + protocol.WinbindFixedStringLen*3 + 8 + 1024
	var req protocol.WinbinddRequest
	req.Length = uint32(requestSize)
	req.Cmd = compatWinbinddGetSidAliasesV2
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("S-1-5-21-5-7-6-7507\x00"))

	buf := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(buf[0:4], req.Length)
	binary.LittleEndian.PutUint32(buf[4:8], req.Cmd)
	binary.LittleEndian.PutUint32(buf[8:12], req.OrigCmd)
	binary.LittleEndian.PutUint32(buf[12:16], req.Pid)
	binary.LittleEndian.PutUint32(buf[16:20], req.Flags)
	binary.LittleEndian.PutUint32(buf[20:24], req.ExtraLen)
	copy(buf[24:24+protocol.WinbindFixedStringLen], req.Domain[:])
	copy(buf[24+protocol.WinbindFixedStringLen:24+protocol.WinbindFixedStringLen*2], req.Agent[:])
	copy(buf[24+protocol.WinbindFixedStringLen*2:24+protocol.WinbindFixedStringLen*3], req.AgentExtra[:])
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3:24+protocol.WinbindFixedStringLen*3+4], req.UID)
	binary.LittleEndian.PutUint32(buf[24+protocol.WinbindFixedStringLen*3+4:24+protocol.WinbindFixedStringLen*3+8], req.GID)
	copy(buf[24+protocol.WinbindFixedStringLen*3+8:], req.Data[:])

	attrs := extractRequestAttributes(traceMetadata{}, buf)
	if got := attrs["cmd"]; got != "47 (WINBINDD_GETSIDALIASES)" {
		t.Fatalf("cmd attribute = %q, want %q", got, "47 (WINBINDD_GETSIDALIASES)")
	}
	if got := attrs["target_sid"]; got != strconv.Quote("S-1-5-21-5-7-6-7507") {
		t.Fatalf("target_sid attribute = %q, want %q", got, strconv.Quote("S-1-5-21-5-7-6-7507"))
	}
	if got := commandNameForResponse(traceMetadata{}, compatWinbinddGetSidAliasesV2, nil); got != "WINBINDD_GETSIDALIASES" {
		t.Fatalf("commandNameForResponse(traceMetadata{}, ) = %q, want %q", got, "WINBINDD_GETSIDALIASES")
	}
}

func TestParseGetUserSIDsFromReferenceStrace(t *testing.T) {
	const wantSID = "S-1-5-21-647557796-3002075530-702996772-7507"

	stracePath := syntheticReferenceTrace(t, "wbinfo--user-sids")
	_, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace failed: %v", err)
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
	var reqData []byte
	respData, found := findCompatGetUserSIDsResponse(comparablePackets)
	if !found {
		t.Fatalf("GETUSERSIDS response packet not found in %s", stracePath)
	}
	for _, packet := range comparablePackets {
		if packet.op == "write" && packet.cmd == compatWinbinddGetUserSIDs {
			reqData = packet.data
			break
		}
	}
	if reqData == nil {
		t.Fatalf("GETUSERSIDS request packet not found in %s", stracePath)
	}

	reqAttrs := extractRequestAttributes(traceMetadata{}, reqData)
	if got := reqAttrs["cmd"]; got != "44 (WINBINDD_GETUSERSIDS)" {
		t.Fatalf("request cmd = %q, want %q", got, "44 (WINBINDD_GETUSERSIDS)")
	}
	if got := reqAttrs["target_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("request target_sid = %q, want %q", got, strconv.Quote(wantSID))
	}

	attrs := extractResponseAttributes(traceMetadata{}, respData, compatWinbinddGetUserSIDs)
	if got := attrs["sid_count_header"]; got != "156" {
		t.Fatalf("sid_count_header = %q, want %q", got, "156")
	}
	if got := attrs["user_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("user_sid = %q, want %q", got, strconv.Quote(wantSID))
	}
	count, err := strconv.Atoi(attrs["sid_count"])
	if err != nil {
		t.Fatalf("sid_count parse failed: %v", err)
	}
	if count != 156 {
		t.Fatalf("sid_count = %d, want %d", count, 156)
	}
}

func TestParseGetUserSIDsFromFailReferenceStraceCmd45UsesFullSID(t *testing.T) {
	const wantSID = "S-1-5-21-647557796-3002075530-702996772-12749"

	stracePath := syntheticReferenceTrace(t, "fail-user-sids")
	_, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace failed: %v", err)
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
	var reqData []byte
	for _, packet := range comparablePackets {
		if packet.op == "write" && packet.cmd == compatWinbinddGetUserDomGroups {
			reqData = packet.data
			break
		}
	}
	if reqData == nil {
		t.Fatalf("GETUSERDOMGROUPS request packet not found in %s", stracePath)
	}

	reqAttrs := extractRequestAttributes(traceMetadata{}, reqData)
	if got := reqAttrs["cmd"]; got != "45 (WINBINDD_GETUSERDOMGROUPS)" {
		t.Fatalf("request cmd = %q, want %q", got, "45 (WINBINDD_GETUSERDOMGROUPS)")
	}
	if got := reqAttrs["target_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("request target_sid = %q, want %q", got, strconv.Quote(wantSID))
	}
}

func TestParseGetPwSidFromReferenceStrace(t *testing.T) {
	const wantSID = "S-1-5-21-647557796-3002075530-702996772-7507"
	wantPasswdLine := strings.Join([]string{
		"user01", "*", "10001", "5000", "Example User One (Consultant)", "/fme/users/user01", "/bin/bash",
	}, ":")

	stracePath := syntheticReferenceTrace(t, "wbinfo--user-sidinfo")
	_, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace failed: %v", err)
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
	var reqData []byte
	respData, found := findCompatGetPwSidResponse(comparablePackets)
	if !found {
		t.Fatalf("GETPWSID response packet not found in %s", stracePath)
	}
	for _, packet := range comparablePackets {
		if packet.op == "write" && packet.cmd == compatWinbinddGetPwSid {
			reqData = packet.data
			break
		}
	}
	if reqData == nil {
		t.Fatalf("GETPWSID request packet not found in %s", stracePath)
	}

	reqAttrs := extractRequestAttributes(traceMetadata{}, reqData)
	if got := reqAttrs["cmd"]; got != "3 (WINBINDD_GETPWSID)" {
		t.Fatalf("request cmd = %q, want %q", got, "3 (WINBINDD_GETPWSID)")
	}
	if got := reqAttrs["target_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("request target_sid = %q, want %q", got, strconv.Quote(wantSID))
	}

	attrs := extractResponseAttributes(traceMetadata{}, respData, compatWinbinddGetPwSid)
	if got := attrs["pw_name"]; got != strconv.Quote("user01") {
		t.Fatalf("pw_name = %q, want %q", got, strconv.Quote("user01"))
	}
	if got := attrs["pw_uid"]; got != "10001" {
		t.Fatalf("pw_uid = %q, want %q", got, "10001")
	}
	if got := attrs["pw_gid"]; got != "5000" {
		t.Fatalf("pw_gid = %q, want %q", got, "5000")
	}
	if got := attrs["passwd_line"]; got != strconv.Quote(wantPasswdLine) {
		t.Fatalf("passwd_line = %q, want %q", got, strconv.Quote(wantPasswdLine))
	}
}

func TestParseGetUserDomGroupsFromReferenceStrace(t *testing.T) {
	const wantSID = "S-1-5-21-647557796-3002075530-702996772-7507"

	stracePath := syntheticReferenceTrace(t, "wbinfo--user-domgroups")
	_, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace failed: %v", err)
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
	var reqData []byte
	respData, found := findCompatGetUserDomGroupsResponse(comparablePackets)
	if !found {
		t.Fatalf("GETUSERDOMGROUPS response packet not found in %s", stracePath)
	}
	for _, packet := range comparablePackets {
		if packet.op == "write" && packet.cmd == compatWinbinddGetUserDomGroups {
			reqData = packet.data
			break
		}
	}
	if reqData == nil {
		t.Fatalf("GETUSERDOMGROUPS request packet not found in %s", stracePath)
	}

	reqAttrs := extractRequestAttributes(traceMetadata{}, reqData)
	if got := reqAttrs["cmd"]; got != "45 (WINBINDD_GETUSERDOMGROUPS)" {
		t.Fatalf("request cmd = %q, want %q", got, "45 (WINBINDD_GETUSERDOMGROUPS)")
	}
	if got := reqAttrs["target_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("request target_sid = %q, want %q", got, strconv.Quote(wantSID))
	}

	attrs := extractResponseAttributes(traceMetadata{}, respData, compatWinbinddGetUserDomGroups)
	if got := attrs["sid_count_header"]; got != "156" {
		t.Fatalf("sid_count_header = %q, want %q", got, "156")
	}
	if got := attrs["user_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("user_sid = %q, want %q", got, strconv.Quote(wantSID))
	}
	count, err := strconv.Atoi(attrs["sid_count"])
	if err != nil {
		t.Fatalf("sid_count parse failed: %v", err)
	}
	if count != 156 {
		t.Fatalf("sid_count = %d, want %d", count, 156)
	}
}

func TestParseGetSidAliasesFromReferenceStrace(t *testing.T) {
	const wantSID = "S-1-5-21-647557796-3002075530-702996772-7507"
	const wantAlias = "S-1-5-21-647557796-3002075530-702996772-26265"

	stracePath := syntheticReferenceTrace(t, "wbinfo--sid-aliases")
	_, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace failed: %v", err)
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
	var reqData []byte
	respData, found := findCompatGetSidAliasesResponse(comparablePackets)
	if !found {
		t.Fatalf("GETSIDALIASES response packet not found in %s", stracePath)
	}
	for _, packet := range comparablePackets {
		if packet.op == "write" && packet.cmd == compatWinbinddGetSidAliases {
			reqData = packet.data
			break
		}
	}
	if reqData == nil {
		t.Fatalf("GETSIDALIASES request packet not found in %s", stracePath)
	}

	reqAttrs := extractRequestAttributes(traceMetadata{}, reqData)
	if got := reqAttrs["cmd"]; got != "46 (WINBINDD_GETSIDALIASES)" {
		t.Fatalf("request cmd = %q, want %q", got, "46 (WINBINDD_GETSIDALIASES)")
	}
	if got := reqAttrs["target_sid"]; got != strconv.Quote(wantSID) {
		t.Fatalf("request target_sid = %q, want %q", got, strconv.Quote(wantSID))
	}

	attrs := extractResponseAttributes(traceMetadata{}, respData, compatWinbinddGetSidAliases)
	if got := attrs["sid_count_header"]; got != "4" {
		t.Fatalf("sid_count_header = %q, want %q", got, "4")
	}
	if got := attrs["alias_sid"]; got != strconv.Quote(wantAlias) {
		t.Fatalf("alias_sid = %q, want %q", got, strconv.Quote(wantAlias))
	}
	count, err := strconv.Atoi(attrs["sid_count"])
	if err != nil {
		t.Fatalf("sid_count parse failed: %v", err)
	}
	if count != 4 {
		t.Fatalf("sid_count = %d, want %d", count, 4)
	}
}

func TestCollectComparablePacketsGetSidAliasesRaw47KeepsSidebandAttached(t *testing.T) {
	stracePath := syntheticReferenceTrace(t, "fail-sid-aliases")
	_, packets, err := parseStrace(t.Context(), stracePath)
	if err != nil {
		t.Fatalf("parseStrace failed: %v", err)
	}

	comparablePackets := collectComparablePackets(traceMetadata{}, packets, nil, nil, true, false)
	for i := 0; i < len(comparablePackets); i++ {
		packet := comparablePackets[i]
		if packet.op != "write" || !isCompatGetSidAliasesCmd(packet.cmd) {
			continue
		}
		reqAttrs := extractRequestAttributes(traceMetadata{}, packet.data)
		if got := reqAttrs["cmd"]; got != "47 (WINBINDD_GETSIDALIASES)" {
			t.Fatalf("cmd attribute = %q, want %q", got, "47 (WINBINDD_GETSIDALIASES)")
		}
		if got := reqAttrs["target_sid"]; got != strconv.Quote("S-1-5-21-647557796-3002075530-702996772-12749") {
			t.Fatalf("target_sid attribute = %q, want %q", got, strconv.Quote("S-1-5-21-647557796-3002075530-702996772-12749"))
		}
		if i+1 >= len(comparablePackets) || comparablePackets[i+1].op != "read" {
			nextOp := "<end>"
			if i+1 < len(comparablePackets) {
				nextOp = comparablePackets[i+1].op
			}
			t.Fatalf("next packet after GETSIDALIASES write is %q, want read", nextOp)
		}
		return
	}
	t.Fatalf("GETSIDALIASES write packet not found in %s", stracePath)
}

func findCompatGetUserSIDsResponse(packets []comparePacket) ([]byte, bool) {
	for i := 0; i+1 < len(packets); i++ {
		if packets[i].op != "write" || packets[i].cmd != compatWinbinddGetUserSIDs {
			continue
		}
		if packets[i+1].op != "read" {
			continue
		}
		return packets[i+1].data, true
	}
	return nil, false
}

func findCompatGetPwSidResponse(packets []comparePacket) ([]byte, bool) {
	for i := 0; i+1 < len(packets); i++ {
		if packets[i].op != "write" || packets[i].cmd != compatWinbinddGetPwSid {
			continue
		}
		if packets[i+1].op != "read" {
			continue
		}
		return packets[i+1].data, true
	}
	return nil, false
}

func findCompatGetUserDomGroupsResponse(packets []comparePacket) ([]byte, bool) {
	for i := 0; i+1 < len(packets); i++ {
		if packets[i].op != "write" || packets[i].cmd != compatWinbinddGetUserDomGroups {
			continue
		}
		if packets[i+1].op != "read" {
			continue
		}
		return packets[i+1].data, true
	}
	return nil, false
}

func findCompatGetSidAliasesResponse(packets []comparePacket) ([]byte, bool) {
	for i := 0; i+1 < len(packets); i++ {
		if packets[i].op != "write" || !isCompatGetSidAliasesCmd(packets[i].cmd) {
			continue
		}
		if packets[i+1].op != "read" {
			continue
		}
		return packets[i+1].data, true
	}
	return nil, false
}

func TestExtractLookupNameComponents_NullSeparatedDomainAndUser(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.Agent[40:], []byte("LABD\x00user01\x00"))

	domain, user := extractLookupNameComponents(traceMetadata{}, &req)
	if domain != "LABD" {
		t.Fatalf("domain = %q, want %q", domain, "LABD")
	}
	if user != "user01" {
		t.Fatalf("user = %q, want %q", user, "user01")
	}
}

func TestExtractLookupNameFromAgentField_NullSeparatedDomainAndUser(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.Agent[40:], []byte("LABD\x00user01\x00"))

	if got := extractLookupNameFromAgentField(traceMetadata{}, &req); got != "user01" {
		t.Fatalf("extractLookupNameFromAgentField(traceMetadata{}, ) = %q, want %q", got, "user01")
	}
}

func TestExtractLookupNameComponents_UsernameAfterZeroGap(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.Agent[40:], []byte("LABD\x00"))
	copy(req.AgentExtra[40:], []byte("user01\x00"))

	domain, user := extractLookupNameComponents(traceMetadata{}, &req)
	if domain != "LABD" {
		t.Fatalf("domain = %q, want %q", domain, "LABD")
	}
	if user != "user01" {
		t.Fatalf("user = %q, want %q", user, "user01")
	}
}

func TestExtractLookupNameComponents_Offset32Layout(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[32:], []byte("LABD\x00"))
	copy(req.AgentExtra[32:], []byte("woifnwf\x00"))

	domain, user := extractLookupNameComponents(traceMetadata{}, &req)
	if domain != "LABD" {
		t.Fatalf("domain = %q, want %q", domain, "LABD")
	}
	if user != "woifnwf" {
		t.Fatalf("user = %q, want %q", user, "woifnwf")
	}
}

func TestExtractLookupNameFromAgentExtraField_Offset32Layout(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.AgentExtra[32:], []byte("woifnwf\x00"))

	if got := extractLookupNameFromAgentExtraField(&req); got != "woifnwf" {
		t.Fatalf("extractLookupNameFromAgentExtraField() = %q, want %q", got, "woifnwf")
	}
}

func TestExtractRequestTargetName_GetGroupsOffset32Layout(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[32:], []byte("woifnwf\x00"))

	if got := extractRequestTargetName(traceMetadata{}, &req); got != "woifnwf" {
		t.Fatalf("extractRequestTargetName(traceMetadata{}, ) = %q, want %q", got, "woifnwf")
	}
}

func TestExtractRequestTargetName_PrefersUser40OverUser32(t *testing.T) {
	var req protocol.WinbinddRequest
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[32:], []byte("from32\x00"))
	copy(req.Agent[40:], []byte("from40\x00"))

	if got := extractRequestTargetName(traceMetadata{}, &req); got != "from40" {
		t.Fatalf("extractRequestTargetName(traceMetadata{}, ) = %q, want %q", got, "from40")
	}
}

func TestDiffListEntries(t *testing.T) {
	ref := []string{"A", "B", "B", "C"}
	live := []string{"B", "C", "D", "D"}

	onlyRef, onlyLive := diffListEntries(ref, live)

	wantOnlyRef := []string{"A", "B"}
	wantOnlyLive := []string{"D (x2)"}

	if len(onlyRef) != len(wantOnlyRef) {
		t.Fatalf("len(onlyRef) = %d, want %d (%v)", len(onlyRef), len(wantOnlyRef), onlyRef)
	}
	for i := range wantOnlyRef {
		if onlyRef[i] != wantOnlyRef[i] {
			t.Fatalf("onlyRef[%d] = %q, want %q", i, onlyRef[i], wantOnlyRef[i])
		}
	}

	if len(onlyLive) != len(wantOnlyLive) {
		t.Fatalf("len(onlyLive) = %d, want %d (%v)", len(onlyLive), len(wantOnlyLive), onlyLive)
	}
	for i := range wantOnlyLive {
		if onlyLive[i] != wantOnlyLive[i] {
			t.Fatalf("onlyLive[%d] = %q, want %q", i, onlyLive[i], wantOnlyLive[i])
		}
	}
}

func TestNormalizeListEntries(t *testing.T) {
	entries := []string{"", "  ", "  foo", "bar  ", " baz "}
	got := normalizeListEntries(entries)
	want := []string{"foo", "bar", "baz"}

	if len(got) != len(want) {
		t.Fatalf("len(got) = %d, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestCanonicalizePamAuthEntry(t *testing.T) {
	entry := "S-1-5-21-749-139-949-35830:0x20000007"
	got := canonicalizePamAuthEntry(entry)
	want := "0x00008BF6:0x20000007"
	if got != want {
		t.Fatalf("canonicalizePamAuthEntry() = %q, want %q", got, want)
	}
}

func TestNormalizePamAuthEntriesForDiff_SIDAndRIDEquivalent(t *testing.T) {
	ref := []string{"S-1-5-21-749-139-949-35830:0x20000007"}
	live := []string{"0x00008BF6:0x20000007"}

	onlyRef, onlyLive := diffListEntries(normalizePamAuthEntriesForDiff(ref), normalizePamAuthEntriesForDiff(live))
	if len(onlyRef) != 0 || len(onlyLive) != 0 {
		t.Fatalf("expected equivalent normalized lists, got onlyRef=%v onlyLive=%v", onlyRef, onlyLive)
	}
}
