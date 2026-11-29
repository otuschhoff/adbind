package windomain

import (
	"errors"
	"testing"
	"unsafe"
)

func TestPrimaryDomainABILayout(t *testing.T) {
	pointer := unsafe.Sizeof(uintptr(0))
	if actual, expected := unsafe.Sizeof(nativePrimaryDomain{}), 24+3*pointer; actual != expected {
		t.Fatalf("primary domain ABI mismatch: got %d expected %d", actual, expected)
	}
}

func TestCopyPrimaryDomain(t *testing.T) {
	badDNS := errors.New("invalid domain name")
	var dns, flat uint16
	for _, tt := range []struct {
		name        string
		role        uint32
		decodeError error
		wantCalls   int
	}{
		{name: "standalone host", role: 2},
		{name: "member workstation", role: 1, wantCalls: 2},
		{name: "member server", role: 3, wantCalls: 2},
		{name: "backup controller", role: 4, wantCalls: 2},
		{name: "primary controller", role: 5, wantCalls: 2},
		{name: "invalid DNS name", role: 3, decodeError: badDNS, wantCalls: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls int
			got := copyPrimaryDomain(&nativePrimaryDomain{role: tt.role, dns: &dns, flat: &flat}, func(value *uint16) (string, error) {
				calls++
				switch value {
				case &dns:
					return "example.test", tt.decodeError
				case &flat:
					return "EXAMPLE", nil
				default:
					t.Fatal("unexpected native name pointer")
					return "", nil
				}
			})
			if calls != tt.wantCalls || !errors.Is(got.DNSErr, tt.decodeError) || got.Joined() != (tt.wantCalls > 0) {
				t.Fatalf("copied %+v after %d calls, want %d", got, calls, tt.wantCalls)
			}
			if tt.wantCalls == 2 && (got.DNS != "example.test" || got.Flat != "EXAMPLE" || got.FlatErr != nil) {
				t.Fatalf("copied unexpected domain names: %+v", got)
			}
		})
	}
}
