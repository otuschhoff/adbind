package keytabutil

import (
	"fmt"

	compat "github.com/otuschhoff/adbind/ad/compat/keytab"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

type (
	EntryMetadata = compat.EntryMetadata
	Selection     = compat.Selection
)

func Metadata(kt *keytab.Keytab) []EntryMetadata {
	return compat.Metadata(kt)
}

func Matches(realm string, components []string, otherRealm string, otherComponents []string) bool {
	return compat.Matches(realm, components, otherRealm, otherComponents)
}

func SelectPrincipal(entries []EntryMetadata, explicit, shortName, realm string) (Selection, error) {
	return compat.SelectPrincipal(entries, explicit, shortName, realm)
}

func ParsePrincipal(explicit, realm string) ([]string, error) {
	return compat.ParsePrincipal(explicit, realm)
}

func usableKey(entry EntryMetadata) bool { return compat.UsableKey(entry) }

func MachineEntryIndexes(kt *keytab.Keytab, realm, account string) []int {
	indexes := make([]int, 0)
	seen := make(map[string]struct{})
	for index, entry := range kt.Entries {
		if !Matches(entry.Principal.Realm, entry.Principal.Components, realm, []string{account}) {
			continue
		}
		key := fmt.Sprintf("%d:%d", entry.KVNO, entry.Key.KeyType)
		if _, found := seen[key]; found {
			continue
		}
		seen[key] = struct{}{}
		indexes = append(indexes, index)
	}
	return indexes
}
