package discovery

import (
	"errors"
	"testing"
)

func TestEnsureDomainDiscovered(t *testing.T) {
	t.Parallel()
	cause := errors.New("router discovery failed")
	for _, tc := range []struct {
		name, input, domain string
		cause               error
	}{
		{name: "empty", input: " \t "},
		{name: "root label", input: " . "},
		{name: "normalized domain", input: " EXAMPLE.TEST. ", domain: "example.test"},
		{name: "router failure", input: " EXAMPLE.TEST. ", domain: "example.test", cause: cause},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			err := ensureDomainDiscovered(tc.input, func(domain string) error {
				calls++
				if domain != tc.domain {
					t.Fatalf("discovered %q, want %q", domain, tc.domain)
				}
				return tc.cause
			})
			wantCalls := 0
			if tc.domain != "" {
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Errorf("discovery calls = %d, want %d", calls, wantCalls)
			}
			if !errors.Is(err, tc.cause) {
				t.Fatalf("error = %v, want cause %v", err, tc.cause)
			}
			if tc.cause != nil && err.Error() != tc.cause.Error() {
				t.Errorf("error text = %q, want %q", err.Error(), tc.cause.Error())
			}
		})
	}
}
