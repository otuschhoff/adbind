package dns

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/otuschhoff/adbind/ad/internal/dnsname"
)

// NormalizeHostname lowercases s, strips a single trailing dot, and validates
// that the result is a well-formed ASCII DNS hostname (non-empty, not an IP
// literal, total length <= 253, labels 1..63 ASCII alphanumeric/hyphen with no
// leading or trailing hyphen).
func NormalizeHostname(s string) (string, error) {
	if s == "" {
		return "", fmt.Errorf("%w: hostname is empty", ErrInvalidOptions)
	}
	normalized := strings.TrimSuffix(strings.ToLower(s), ".")
	if normalized == "" {
		return "", fmt.Errorf("%w: hostname %q is empty", ErrInvalidOptions, s)
	}
	if _, err := netip.ParseAddr(normalized); err == nil {
		return "", fmt.Errorf("%w: hostname %q must not be an IP address", ErrInvalidOptions, s)
	}
	if !dnsname.Valid(normalized) {
		return "", fmt.Errorf("%w: invalid DNS hostname %q", ErrInvalidOptions, s)
	}
	return normalized, nil
}
