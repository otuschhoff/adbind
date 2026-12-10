package prompt

import "testing"

func TestNormalizeOSUsername(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw  string
		want string
	}{
		{raw: "alice", want: "alice"},
		{raw: `DOMAIN\alice`, want: "alice"},
		{raw: `CORP\sub\alice`, want: "alice"},
		{raw: "host/alice", want: "alice"},
		{raw: "alice@example.com", want: "alice"},
		{raw: `DOMAIN\alice@example.com`, want: "alice"},
		{raw: " host/alice@EXAMPLE.COM ", want: "alice"},
		{raw: `DOMAIN\`, want: ""},
		{raw: "", want: ""},
	}
	for _, tc := range cases {
		if got := normalizeOSUsername(tc.raw); got != tc.want {
			t.Errorf("normalizeOSUsername(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
