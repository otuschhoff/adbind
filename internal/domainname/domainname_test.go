package domainname

import "testing"

func TestNormalize(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, input, want string }{
		{name: "normalized", input: "example.com", want: "example.com"},
		{name: "configured domain", input: "\tExAmPlE.COM. ", want: "example.com"},
		{name: "one trailing dot only", input: "ExAmPlE.COM..", want: "example.com."},
		{name: "root", input: ".", want: ""},
		{name: "unspecified", input: " \t", want: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := Normalize(tt.input); got != tt.want {
				t.Errorf("Normalize(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
