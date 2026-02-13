package main

import (
	"bytes"
	"testing"
)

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

			// Verify expected numbers are present
			for _, num := range tt.wantNums {
				if !filter[num] {
					t.Fatalf("expected packet %d to be included", num)
				}
			}

			// Verify no extra numbers
			if len(filter) != len(tt.wantNums) {
				t.Fatalf("expected %d packets, got %d", len(tt.wantNums), len(filter))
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
			name:      "large command number",
			input:     "4294967295",
			wantCmds:  []uint32{4294967295},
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
	if _, ok := parseExecveArgs(other); ok {
		t.Fatalf("expected non-wbinfo execve to be ignored")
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
