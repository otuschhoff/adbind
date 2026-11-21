// Package keytab bridges legacy keytab and private-file APIs.
// SDK public feature packages expose metadata only.
package keytab

import (
	"os"

	"github.com/otuschhoff/adbind/ad/internal/fileguard"
	"github.com/otuschhoff/adbind/ad/internal/keytabfile"
	vendor "github.com/otuschhoff/gokrb5/v8/keytab"
)

type (
	// EntryMetadata describes a keytab entry without exposing key material.
	EntryMetadata = keytabfile.EntryMetadata
	// Selection describes the principal selected from keytab metadata.
	Selection = keytabfile.Selection
)

// Load reads a keytab using the shared private-file policy.
func Load(path string) (*vendor.Keytab, error) {
	return keytabfile.Load(path) //nolint:wrapcheck // Preserve the original file or decode error.
}

// Erase clears key material held by the keytab.
func Erase(kt *vendor.Keytab) { keytabfile.Erase(kt) }

// Metadata describes the keytab entries without exporting their keys.
func Metadata(kt *vendor.Keytab) []EntryMetadata {
	return keytabfile.Metadata(kt)
}

// SelectPrincipal selects a principal using the shared keytab rules.
func SelectPrincipal(entries []EntryMetadata, explicit, shortName, realm string) (Selection, error) {
	return keytabfile.SelectPrincipal(entries, explicit, shortName, realm) //nolint:wrapcheck // Preserve the original selection error.
}

// Matches reports whether the realm and components identify the same principal.
func Matches(realm string, components []string, otherRealm string, otherComponents []string) bool {
	return keytabfile.Matches(realm, components, otherRealm, otherComponents)
}

// ParsePrincipal parses principal components for the supplied realm.
func ParsePrincipal(explicit, realm string) ([]string, error) {
	return keytabfile.ParsePrincipal(explicit, realm) //nolint:wrapcheck // Preserve the original principal error.
}

// UsableKey reports whether the entry metadata describes a usable key.
func UsableKey(entry EntryMetadata) bool { return keytabfile.UsableKey(entry) }

// ReadPrivateFile reads a bounded file under the shared private-input policy.
func ReadPrivateFile(path string, maxBytes int64) ([]byte, error) {
	return fileguard.ReadPrivateFile(path, maxBytes) //nolint:wrapcheck // Preserve the original policy or filesystem error.
}

// OpenPrivateInput opens an input after enforcing the shared private-file policy.
func OpenPrivateInput(path string) (*os.File, error) {
	return fileguard.OpenPrivateInput(path) //nolint:wrapcheck // Preserve the original policy or filesystem error.
}
