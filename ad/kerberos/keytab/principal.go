// Package keytab inspects private keytabs without exposing their key material.
package keytab

import "github.com/otuschhoff/adbind/ad/internal/keytabfile"

type (
	EntryMetadata = keytabfile.EntryMetadata
	Selection     = keytabfile.Selection
)

// Inspect returns detached metadata from a bounded, private keytab file.
func Inspect(path string) ([]EntryMetadata, error) {
	kt, err := keytabfile.Load(path)
	if err != nil {
		return nil, err
	}
	defer keytabfile.Erase(kt)
	return keytabfile.Metadata(kt), nil
}

func SelectPrincipal(entries []EntryMetadata, explicit, shortName, realm string) (Selection, error) {
	return keytabfile.SelectPrincipal(entries, explicit, shortName, realm)
}

func Matches(realm string, components []string, otherRealm string, otherComponents []string) bool {
	return keytabfile.Matches(realm, components, otherRealm, otherComponents)
}

func ParsePrincipal(explicit, realm string) ([]string, error) {
	return keytabfile.ParsePrincipal(explicit, realm)
}
