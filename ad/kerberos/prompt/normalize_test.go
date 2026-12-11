package prompt_test

import (
	"testing"

	"github.com/otuschhoff/adbind/ad/kerberos/prompt"
)

func TestNormalizeUsername(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ raw, want string }{
		{"alice", "alice"},
		{"  EXAMPLE\\alice  ", "alice"},
		{"host/alice@EXAMPLE.TEST", "alice"},
		{"alice@example.test", "alice"},
		{"", ""},
	} {
		if got := prompt.NormalizeUsername(tc.raw); got != tc.want {
			t.Fatalf("NormalizeUsername(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
