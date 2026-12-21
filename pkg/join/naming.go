package join

import (
	"errors"
	"fmt"
	"strings"
)

// MaxComputerNameLength is the NetBIOS computer-account name limit supported by the join workflow.
const (
	MaxComputerNameLength = 15
	maxDNSNameLen         = 253
	maxDNSLabelLen        = 63
)

// ErrComputerNameTooLong marks a computer name that exceeds the AD NetBIOS limit.
var ErrComputerNameTooLong = errors.New("computer name exceeds AD NetBIOS limit")

// ValidateComputerName normalizes and validates an AD computer-account base name.
func ValidateComputerName(name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return "", errors.New("computer name cannot be empty; supply a base name without $")
	}
	if strings.Contains(name, "$") {
		return "", errors.New("computer name must be a base name without $; the account suffix is appended automatically")
	}
	if len(name) > MaxComputerNameLength {
		return "", fmt.Errorf("%w of %d characters: %q; supply --computer-name without $ or explicit shortening rules", ErrComputerNameTooLong, MaxComputerNameLength, name)
	}
	for i := range len(name) {
		character := name[i]
		if !isDNSLabelByte(character) && character != '_' {
			return "", errors.New("computer name permits only ASCII letters, digits, hyphens and underscores; supply a base name without DNS labels or $")
		}
	}
	return name, nil
}

// HostComputerName derives and validates a computer name from the first label of a host name.
func HostComputerName(hostname string) (string, error) {
	if err := validateHostname(hostname); err != nil {
		return "", err
	}
	first, _, _ := strings.Cut(strings.TrimSuffix(hostname, "."), ".")
	return ValidateComputerName(first)
}

func validateHostname(hostname string) error {
	hostname = strings.TrimSuffix(hostname, ".")
	if hostname == "" || len(hostname) > maxDNSNameLen {
		return errors.New("local hostname must be a nonempty DNS name of at most 253 characters")
	}
	for label := range strings.SplitSeq(hostname, ".") {
		if label == "" || len(label) > maxDNSLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("local hostname contains an invalid DNS label")
		}
		for i := range len(label) {
			character := label[i]
			if character >= 'A' && character <= 'Z' {
				character += 'a' - 'A'
			}
			if !isDNSLabelByte(character) {
				return errors.New("local hostname contains unsupported DNS characters")
			}
		}
	}
	return nil
}

func isDNSLabelByte(character byte) bool {
	return character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-'
}
