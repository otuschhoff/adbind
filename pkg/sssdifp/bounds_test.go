package sssdifp

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/godbus/dbus/v5"

	"github.com/otuschhoff/adbind/pkg/identityquery"
)

func TestInfoPipeExactCompleteProjectionBudget(t *testing.T) {
	values := map[string]dbus.Variant{}
	remaining := MaxProjectionBytes
	for _, name := range []string{"name", "gecos", "homeDirectory", "loginShell"} {
		remaining -= len(name) + 64
	}
	for _, name := range []string{"name", "gecos", "homeDirectory"} {
		values[name] = dbus.MakeVariant(strings.Repeat("x", MaxText))
		remaining -= MaxText
	}
	values["loginShell"] = dbus.MakeVariant(strings.Repeat("x", remaining))
	if err := boundedReply([]any{values}); err != nil {
		t.Fatal("exact projection budget rejected", err)
	}
	values["loginShell"] = dbus.MakeVariant(strings.Repeat("x", remaining+1))
	if err := boundedReply([]any{values}); identityquery.CodeOf(err) != identityquery.TooLarge {
		t.Fatal("one-byte overflow admitted", err)
	}
	for _, invalid := range [][]any{nil, {nil}, {true}, {[]string{"raw"}}, {Root, Root}} {
		if err := boundedReply(invalid); identityquery.CodeOf(err) != identityquery.InvalidMapping {
			t.Fatal(invalid, err)
		}
	}
}

func FuzzInfoPipeObjectPaths(f *testing.F) {
	for _, seed := range []string{"example.test", "EXAMPLE", "a_b", "_2e", "", "démo.test", string(Root) + "/Users/example_2etest/20001"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > maxPathBytes {
			return
		}
		_, _ = parseObject(dbus.ObjectPath(text))
		if utf8.ValidString(text) && !strings.ContainsRune(text, 0) {
			decoded, err := unescape(escape(text))
			if err != nil || decoded != text {
				t.Fatal("path escape roundtrip", text, decoded, err)
			}
		}
	})
}
