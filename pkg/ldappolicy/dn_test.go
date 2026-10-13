package ldappolicy

import "testing"

func TestDNAttributeType(t *testing.T) {
	for _, name := range []string{"OU", "cn", "custom-1", "2.5.4.11", "1.2.0"} {
		if !DNAttributeType(name) {
			t.Fatal("valid RFC4514 attribute type rejected", name)
		}
	}
	for _, name := range []string{"", "1", "1cn", "bad!", "bad_name", "2..4", "2.05.4", ".2.5", "2.5.", "oid.2", "cn;binary", "é"} {
		if DNAttributeType(name) {
			t.Fatal("invalid RFC4514 attribute type accepted", name)
		}
	}
}
