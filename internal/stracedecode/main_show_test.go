package stracedecode

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestShowPacketCount(t *testing.T) {
	t.Parallel()

	var trace strings.Builder
	record := func(op string, data []byte) {
		fmt.Fprintf(&trace, "%s(3, \"%s\", %d) = %d\n", op, replayEscaped(data), len(data), len(data))
	}
	record("read", replayFrame(8)) // A read before the first write starts with command 0.
	first := makeRequestWithCmdAndUser(18, "wbinfo")
	record("write", first[:100])
	record("write", first[100:])
	record("read", []byte("plain text"))
	record("read", replayFrame(8))
	record("write", makeRequestWithCmdAndUser(13, "wbinfo"))
	record("read", replayFrame(8))
	record("read", nil)
	record("write", []byte{32, 0, 0, 0, 255, 255, 255, 255})
	record("write", []byte("\x7fELF"))
	record("read", replayFrame(8))
	path := writeTraceText(t, trace.String())
	header := regexp.MustCompile(`(?m)^packet ([0-9]+): .* line=([0-9]+)$`)

	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{name: "unfiltered", want: []string{"1/2", "2/4", "3/5", "4/6", "5/7"}},
		{name: "command", args: []string{"--cmd", "13"}, want: []string{"1/6", "2/7"}},
		{name: "packet in command selection", args: []string{"--cmd", "13", "--packet", "2"}, want: []string{"2/7"}},
		{name: "packet outside command selection", args: []string{"--cmd", "13", "--packet", "3"}},
		{name: "no matching commands", args: []string{"--cmd", "99"}},
		{name: "read before first write", args: []string{"--cmd", "0", "--no-wait-for-write"}, want: []string{"1/1"}},
		{name: "text filter", args: []string{"--cmd", "18", "--text-filter"}, want: []string{"1/2", "2/5"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			cmd := newCommand(nil)
			cmd.SetOut(&output)
			cmd.SetArgs(append([]string{"show", "--file", path}, tc.args...))
			if err := cmd.ExecuteContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, match := range header.FindAllStringSubmatch(output.String(), -1) {
				got = append(got, match[1]+"/"+match[2])
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("packet number/line = %v, want %v", got, tc.want)
			}
			if want := fmt.Sprintf("packets: %d\n", len(tc.want)); !strings.HasPrefix(output.String(), want) {
				first, _, _ := strings.Cut(output.String(), "\n")
				t.Fatalf("summary = %q, want %q", first, strings.TrimSuffix(want, "\n"))
			}
			const warning = "WARN: packet 9 (write) expected len=32, collected len=12 after append attempt"
			if strings.Count(output.String(), warning) != 1 {
				t.Fatal("expected exactly one incomplete-write warning, excluded from the count")
			}
		})
	}
}
