package keytabfile

import (
	"strings"
	"testing"
)

func TestMatches(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		realm string
		parts []string
		want  bool
	}{
		{name: "case folded", realm: "example.test", parts: []string{"HOST", "Web"}, want: true},
		{name: "too few components", realm: "example.test", parts: []string{"host"}},
		{name: "too many components", realm: "example.test", parts: []string{"host", "web", "extra"}},
		{name: "different order", realm: "example.test", parts: []string{"web", "host"}},
		{name: "different realm", realm: "other.test", parts: []string{"host", "web"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Matches("EXAMPLE.TEST", []string{"host", "web"}, tc.realm, tc.parts); got != tc.want {
				t.Errorf("Matches = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestSelectPrincipal(t *testing.T) {
	machine := func(name, realm string, enctype int32, length int) EntryMetadata {
		return EntryMetadata{realm, []string{name}, enctype, length}
	}
	expected := machine("WEBHOST$", "EXAMPLE.TEST", 18, 32)
	alternate := machine("RENAMED$", "EXAMPLE.TEST", 17, 16)
	tests := []struct {
		name     string
		entries  []EntryMetadata
		explicit string
		host     string
		realm    string
		want     Selection
		err      string
	}{
		{"expected", []EntryMetadata{alternate, expected}, "", "webhost.example.test", "example.test", Selection{"WEBHOST$@EXAMPLE.TEST", "hostname", false}, ""},
		{"alternate", []EntryMetadata{alternate}, "", "webhost", "EXAMPLE.TEST", Selection{"RENAMED$@EXAMPLE.TEST", "keytab_machine", true}, ""},
		{"duplicate key versions", []EntryMetadata{alternate, alternate, machine("renamed$", "example.test", 18, 32)}, "", "webhost", "EXAMPLE.TEST", Selection{"RENAMED$@EXAMPLE.TEST", "keytab_machine", true}, ""},
		{"explicit alternate", []EntryMetadata{expected, alternate}, "RENAMED$@example.test", "webhost", "EXAMPLE.TEST", Selection{"RENAMED$@EXAMPLE.TEST", "explicit", false}, ""},
		{"explicit SPN allowed", []EntryMetadata{{"EXAMPLE.TEST", []string{"host", "webhost.example.test"}, 18, 32}}, "host/webhost.example.test@EXAMPLE.TEST", "webhost", "EXAMPLE.TEST", Selection{"host/webhost.example.test@EXAMPLE.TEST", "explicit", false}, ""},
		{"SPNs excluded", []EntryMetadata{{"EXAMPLE.TEST", []string{"host", "webhost$"}, 18, 32}}, "", "webhost", "EXAMPLE.TEST", Selection{}, "no machine-account"},
		{"embedded SPN excluded", []EntryMetadata{machine("host/webhost$", "EXAMPLE.TEST", 18, 32)}, "", "webhost", "EXAMPLE.TEST", Selection{}, "no machine-account"},
		{"users excluded", []EntryMetadata{machine("alice", "EXAMPLE.TEST", 18, 32)}, "", "webhost", "EXAMPLE.TEST", Selection{}, "no machine-account"},
		{"foreign realm excluded", []EntryMetadata{machine("WEBHOST$", "FOREIGN.TEST", 18, 32)}, "", "webhost", "EXAMPLE.TEST", Selection{}, "no machine-account"},
		{"ambiguous", []EntryMetadata{alternate, machine("OTHER$", "EXAMPLE.TEST", 18, 32)}, "", "webhost", "EXAMPLE.TEST", Selection{}, "ambiguous"},
		{"ambiguity includes unusable identity", []EntryMetadata{alternate, machine("OTHER$", "EXAMPLE.TEST", 23, 16)}, "", "webhost", "EXAMPLE.TEST", Selection{}, "ambiguous"},
		{"expected unusable never falls back", []EntryMetadata{machine("WEBHOST$", "EXAMPLE.TEST", 23, 16), alternate}, "", "webhost", "EXAMPLE.TEST", Selection{}, "no usable"},
		{"expected corrupt length", []EntryMetadata{machine("WEBHOST$", "EXAMPLE.TEST", 18, 16), alternate}, "", "webhost", "EXAMPLE.TEST", Selection{}, "no usable"},
		{"expected has one usable key", []EntryMetadata{machine("WEBHOST$", "EXAMPLE.TEST", 23, 16), expected}, "", "webhost", "EXAMPLE.TEST", Selection{"WEBHOST$@EXAMPLE.TEST", "hostname", false}, ""},
		{"alternate unusable", []EntryMetadata{machine("OTHER$", "EXAMPLE.TEST", 18, 0)}, "", "webhost", "EXAMPLE.TEST", Selection{}, "no usable"},
		{"explicit missing never falls back", []EntryMetadata{expected}, "MISSING$@EXAMPLE.TEST", "webhost", "EXAMPLE.TEST", Selection{}, "absent"},
		{"explicit unusable never falls back", []EntryMetadata{expected, machine("BAD$", "EXAMPLE.TEST", 23, 16)}, "BAD$@EXAMPLE.TEST", "webhost", "EXAMPLE.TEST", Selection{}, "no usable"},
		{"explicit foreign realm", []EntryMetadata{expected}, "WEBHOST$@FOREIGN.TEST", "webhost", "EXAMPLE.TEST", Selection{}, "realm"},
		{"explicit malformed", []EntryMetadata{expected}, "WEBHOST$", "webhost", "EXAMPLE.TEST", Selection{}, "fully qualified"},
		{"explicit empty component", []EntryMetadata{expected}, "host//@EXAMPLE.TEST", "webhost", "EXAMPLE.TEST", Selection{}, "empty component"},
		{"explicit Unicode whitespace", []EntryMetadata{expected}, "WEB\u00a0HOST$@EXAMPLE.TEST", "webhost", "EXAMPLE.TEST", Selection{}, "fully qualified"},
		{"implicit Unicode whitespace", []EntryMetadata{machine("BAD\u00a0NAME$", "EXAMPLE.TEST", 18, 32)}, "", "webhost", "EXAMPLE.TEST", Selection{}, "no machine-account"},
		{"realm escape", []EntryMetadata{expected}, "", "webhost", "EXAMPLE\\TEST", Selection{}, "realm"},
		{"invalid host", []EntryMetadata{alternate}, "", "bad/name", "EXAMPLE.TEST", Selection{}, "short name"},
		{"missing realm", []EntryMetadata{expected}, "", "webhost", "", Selection{}, "realm"},
		{"no entries", nil, "", "webhost", "EXAMPLE.TEST", Selection{}, "no machine-account"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := SelectPrincipal(test.entries, test.explicit, test.host, test.realm)
			if test.err != "" {
				if err == nil || !strings.Contains(err.Error(), test.err) || got != (Selection{}) {
					t.Fatalf("got %+v, %v; want error %q", got, err, test.err)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("got %+v, %v; want %+v", got, err, test.want)
			}
			reversed := append([]EntryMetadata(nil), test.entries...)
			for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
				reversed[left], reversed[right] = reversed[right], reversed[left]
			}
			again, err := SelectPrincipal(reversed, test.explicit, test.host, test.realm)
			if err != nil || again != got {
				t.Fatal("selection depends on keytab entry order", again, err)
			}
		})
	}
}

func TestUsableEnctypes(t *testing.T) {
	for _, value := range []struct {
		enctype int32
		length  int
	}{{17, 16}, {18, 32}, {19, 16}, {20, 32}} {
		selection, err := SelectPrincipal([]EntryMetadata{{"EXAMPLE.TEST", []string{"WEBHOST$"}, value.enctype, value.length}}, "", "webhost", "EXAMPLE.TEST")
		if err != nil || selection.Source != "hostname" {
			t.Fatal("usable AES key rejected", value, err)
		}
	}
}
