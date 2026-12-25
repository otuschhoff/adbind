package keytabutil

import (
	"slices"

	"github.com/otuschhoff/gokrb5/v9/keytab"
)

// Metadata returns detached, non-secret descriptors from an in-memory keytab.
func Metadata(kt *keytab.Keytab) []EntryMetadata {
	if kt == nil {
		return nil
	}
	entries := make([]EntryMetadata, 0, len(kt.Entries))
	for _, entry := range kt.Entries {
		entries = append(entries, EntryMetadata{
			Realm:      entry.Principal.Realm,
			Components: slices.Clone(entry.Principal.Components),
			Enctype:    entry.Key.KeyType,
			KeyLength:  len(entry.Key.KeyValue),
		})
	}
	return entries
}
