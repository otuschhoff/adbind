package keytabutil

import (
	"fmt"

	sdkkeytab "github.com/otuschhoff/adbind/ad/kerberos/keytab"
	vendorkeytab "github.com/otuschhoff/gokrb5/v9/keytab"
)

type (
	// EntryMetadata describes a keytab principal entry without exposing the key material.
	EntryMetadata = sdkkeytab.EntryMetadata
	// Selection identifies a principal and its matching keytab entries.
	Selection = sdkkeytab.Selection
)

// Matches reports whether two principal identities have equal realm and component values.
func Matches(realm string, components []string, otherRealm string, otherComponents []string) bool {
	return sdkkeytab.Matches(
		realm,
		components,
		otherRealm,
		otherComponents,
	)
}

// SelectPrincipal resolves an explicit or short machine name to one principal selection.
func SelectPrincipal(entries []EntryMetadata, explicit, shortName, realm string) (Selection, error) {
	selection, err := sdkkeytab.SelectPrincipal(
		entries,
		explicit,
		shortName,
		realm,
	)
	if err != nil {
		return selection, fmt.Errorf("select keytab principal: %w", err)
	}
	return selection, nil
}

// ParsePrincipal validates a principal string or short machine name and returns its components.
func ParsePrincipal(explicit, realm string) ([]string, error) {
	components, err := sdkkeytab.ParsePrincipal(explicit, realm)
	if err != nil {
		return components, fmt.Errorf("parse keytab principal: %w", err)
	}
	return components, nil
}

// MachineEntryIndexes returns the distinct KVNO/key-type indexes for a machine principal.
func MachineEntryIndexes(kt *vendorkeytab.Keytab, realm, account string) []int {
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
