package winbindxid

import "testing"

func TestParseToken(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, input string
		kind        byte
		id          uint32
	}{
		{name: "zero", input: "U0", kind: 'U'},
		{name: "lowercase and leading zeros", input: "g007001", kind: 'G', id: 7001},
		{name: "maximum", input: "b4294967295", kind: 'B', id: 4294967295},
		{name: "overflow", input: "U4294967296"},
		{name: "signed", input: "U+1"},
		{name: "trailing whitespace", input: "U1 "},
		{name: "non-ascii digits", input: "U\u0661"},
		{name: "wrong kind", input: "X1"},
		{name: "missing id", input: "G"},
		{name: "empty"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			kind, id, ok := ParseToken(tt.input)
			if kind != tt.kind || id != tt.id || ok != (tt.kind != 0) {
				t.Fatalf("ParseToken(%q) = (%q, %d, %t)", tt.input, kind, id, ok)
			}
		})
	}
}
