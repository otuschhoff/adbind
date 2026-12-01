package homepath

import "testing"

func TestNormalizeBase(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, input, want string }{
		{name: "default", input: " \t", want: "/home"},
		{name: "relative base", input: " users/// ", want: "/users"},
		{name: "root", input: "///", want: "/"},
		{name: "preserve interior components", input: "/a//../b/", want: "/a//../b"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizeBase(tt.input); got != tt.want {
				t.Errorf("NormalizeBase(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
