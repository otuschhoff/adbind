package sspimachine

import (
	"fmt"
	"testing"
)

func TestNativeDomainName(t *testing.T) {
	t.Parallel()
	name := []uint16{'D', 'C', 0}
	if got, err := nativeString(&name[0]); err != nil || got != "DC" {
		t.Fatalf("nativeString = %q, %v", got, err)
	}
	var missingTerminator [4096]uint16
	for i := range missingTerminator {
		missingTerminator[i] = 'D'
	}
	if _, err := nativeString(&missingTerminator[0]); err == nil {
		t.Fatal("accepted a name without a terminator")
	}
}

func TestNativeDomainStatus(t *testing.T) {
	t.Parallel()
	wrapped := fmt.Errorf("lookup domain: %w", nativeStatus("domain_identity", 0x80090304))
	if stage, status, ok := nativeFailure(wrapped); !ok || stage != "domain_identity" || status != 0x80090304 {
		t.Fatalf("nativeFailure = %q, %#x, %t", stage, status, ok)
	}
}
