// Package keytabfile owns private keytab loading for SDK internals.
package keytabfile

import (
	"github.com/otuschhoff/adbind/ad/internal/fileguard"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

// MaxBytes is the private keytab file size limit.
const MaxBytes int64 = 1 << 20

// EntryMetadata identifies a keytab entry without exposing key bytes.
type EntryMetadata struct {
	Realm      string
	Components []string
	Enctype    int32
	KeyLength  int
}

// Load reads a bounded private keytab. The caller must erase it when finished.
func Load(path string) (*keytab.Keytab, error) {
	body, err := fileguard.ReadPrivateFile(path, MaxBytes)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original filesystem or file policy error for compatibility callers.
	}
	defer clear(body)
	kt := keytab.New()
	if err := kt.Unmarshal(body); err != nil {
		Erase(kt)
		return nil, err //nolint:wrapcheck // Preserve the original decode error for compatibility callers.
	}
	return kt, nil
}

// Erase clears and releases the key bytes owned by kt. A nil keytab is ignored.
func Erase(kt *keytab.Keytab) {
	if kt == nil {
		return
	}
	for index := range kt.Entries {
		clear(kt.Entries[index].Key.KeyValue)
		kt.Entries[index].Key.KeyValue = nil
	}
}

// Metadata returns a detached copy of the entries' non-key metadata.
func Metadata(kt *keytab.Keytab) []EntryMetadata {
	if kt == nil {
		return nil
	}
	entries := make([]EntryMetadata, 0, len(kt.Entries))
	for _, entry := range kt.Entries {
		entries = append(entries, EntryMetadata{
			Realm: entry.Principal.Realm, Components: append([]string(nil), entry.Principal.Components...),
			Enctype: entry.Key.KeyType, KeyLength: len(entry.Key.KeyValue),
		})
	}
	return entries
}
