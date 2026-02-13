package main

import (
	"bytes"
	"testing"
)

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
