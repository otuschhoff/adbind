// Package domainname normalizes daemon AD DNS domain names.
package domainname

import "strings"

// Normalize folds case and removes surrounding whitespace and one trailing
// root dot. It does not validate names or convert them to IDNA.
func Normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}
