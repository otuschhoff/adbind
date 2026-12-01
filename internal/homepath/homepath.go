// Package homepath defines the daemon's POSIX home-directory base policy.
package homepath

import "strings"

// DefaultBase is the fallback when no POSIX home-directory base is configured.
const DefaultBase = "/home"

// NormalizeBase makes a POSIX base absolute without cleaning path components.
func NormalizeBase(base string) string {
	base = strings.TrimSpace(base)
	if base == "" {
		return DefaultBase
	}
	if !strings.HasPrefix(base, "/") {
		base = "/" + base
	}
	base = strings.TrimRight(base, "/")
	if base == "" {
		return "/"
	}
	return base
}
