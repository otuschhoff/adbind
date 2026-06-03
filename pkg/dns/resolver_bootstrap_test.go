package dns

import "testing"

func TestIsUsableBootstrapDNSServer(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		usable bool
	}{
		{name: "empty", input: "", usable: false},
		{name: "proxy-zero", input: "0", usable: false},
		{name: "localhost-name", input: "localhost", usable: false},
		{name: "loopback-ipv4", input: "127.0.0.1", usable: false},
		{name: "loopback-ipv6", input: "::1", usable: false},
		{name: "unspecified-ipv4", input: "0.0.0.0", usable: false},
		{name: "invalid", input: "not-an-ip", usable: false},
		{name: "valid-ipv4", input: "203.0.113.53", usable: true},
		{name: "valid-ipv6", input: "2001:db8::53", usable: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isUsableBootstrapDNSServer(tc.input); got != tc.usable {
				t.Fatalf("isUsableBootstrapDNSServer(%q) = %v, want %v", tc.input, got, tc.usable)
			}
		})
	}
}

func TestSanitizeBootstrapDNSServers(t *testing.T) {
	input := []string{"127.0.0.1", "198.51.100.53", "198.51.100.53", "0", " 198.51.100.54 ", "localhost", "::1"}
	got := sanitizeBootstrapDNSServers(input)

	if len(got) != 2 {
		t.Fatalf("sanitizeBootstrapDNSServers() len = %d, want 2 (%v)", len(got), got)
	}
	if got[0] != "198.51.100.53" {
		t.Fatalf("sanitizeBootstrapDNSServers()[0] = %q, want %q", got[0], "198.51.100.53")
	}
	if got[1] != "198.51.100.54" {
		t.Fatalf("sanitizeBootstrapDNSServers()[1] = %q, want %q", got[1], "198.51.100.54")
	}
}
