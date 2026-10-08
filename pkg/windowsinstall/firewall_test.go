package windowsinstall

import "testing"

func TestFirewallCanonicalRestrictions(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"192.0.2.10/255.255.255.255", "192.0.2.10/32"},
		{"192.0.2.19/255.255.255.0", "192.0.2.0/24"},
		{"192.0.2.0/24", "192.0.2.0/24"},
		{"2001:db8::1/64", "2001:db8::/64"},
		{"2001:db8::1", "2001:db8::1/128"},
		{"192.0.2.2,192.0.2.1", "192.0.2.1/32,192.0.2.2/32"},
		{"*", "*"},
	} {
		actual, err := canonicalFirewallAddresses(test.input)
		if err != nil || actual != test.want {
			t.Fatalf("restriction %q: %q %v", test.input, actual, err)
		}
	}
	for _, invalid := range []string{"", "LocalSubnet", "192.0.2.0/255.0.255.0", "192.0.2.1-192.0.2.9", "2001:db8::/255.255.255.0"} {
		if _, err := canonicalFirewallAddresses(invalid); err == nil {
			t.Fatalf("accepted unsupported restriction %q", invalid)
		}
	}
}
