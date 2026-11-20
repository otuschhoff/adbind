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
	EntryMetadata = keytabfile.EntryMetadata
	Selection     = keytabfile.Selection
)

func Load(path string) (*vendor.Keytab, error) { return keytabfile.Load(path) }
func Erase(kt *vendor.Keytab)                  { keytabfile.Erase(kt) }
func Metadata(kt *vendor.Keytab) []EntryMetadata {
	return keytabfile.Metadata(kt)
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
func UsableKey(entry EntryMetadata) bool { return keytabfile.UsableKey(entry) }
func ReadPrivateFile(path string, maxBytes int64) ([]byte, error) {
	return fileguard.ReadPrivateFile(path, maxBytes)
}

func OpenPrivateInput(path string) (*os.File, error) {
	return fileguard.OpenPrivateInput(path)
}
