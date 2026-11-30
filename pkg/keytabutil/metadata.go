package keytabutil

import (
	compat "github.com/otuschhoff/adbind/ad/compat/keytab"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

// Metadata returns detached, non-secret descriptors from an in-memory keytab.
func Metadata(kt *keytab.Keytab) []EntryMetadata {
	return compat.Metadata(kt)
}

func usableKey(entry EntryMetadata) bool { return compat.UsableKey(entry) }
