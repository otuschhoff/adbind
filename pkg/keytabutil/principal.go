package keytabutil

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/otuschhoff/gokrb5/v8/crypto"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

type EntryMetadata struct {
	Realm      string
	Components []string
	Enctype    int32
	KeyLength  int
}

type Selection struct {
	Principal        string `json:"principal"`
	Source           string `json:"source"`
	HostnameMismatch bool   `json:"hostname_mismatch"`
}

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

func Matches(realm string, components []string, otherRealm string, otherComponents []string) bool {
	if !strings.EqualFold(realm, otherRealm) || len(components) != len(otherComponents) {
		return false
	}
	for index := range components {
		if !strings.EqualFold(components[index], otherComponents[index]) {
			return false
		}
	}
	return true
}

func SelectPrincipal(entries []EntryMetadata, explicit, shortName, realm string) (Selection, error) {
	realm = strings.ToUpper(strings.TrimSpace(realm))
	if realm == "" || strings.ContainsAny(realm, "/@\\\x00") || hasWhitespace(realm) {
		return Selection{}, fmt.Errorf("machine principal selection requires a valid realm")
	}
	selectIdentity := func(components []string, selectedRealm, source string, mismatch bool) (Selection, error) {
		found := false
		for _, entry := range entries {
			if !Matches(entry.Realm, entry.Components, selectedRealm, components) {
				continue
			}
			found = true
			if usableKey(entry) {
				return Selection{strings.Join(components, "/") + "@" + selectedRealm, source, mismatch}, nil
			}
		}
		if found {
			return Selection{}, fmt.Errorf("selected keytab principal has no usable AES keys")
		}
		return Selection{}, fmt.Errorf("selected principal is absent from keytab")
	}
	if explicit != "" {
		components, err := ParsePrincipal(explicit, realm)
		if err != nil {
			return Selection{}, err
		}
		return selectIdentity(components, realm, "explicit", false)
	}

	shortName = strings.ToUpper(strings.Split(strings.TrimSpace(shortName), ".")[0])
	if shortName == "" || strings.ContainsAny(shortName, "/@$\\\x00") || hasWhitespace(shortName) {
		return Selection{}, fmt.Errorf("machine principal selection requires a valid computer short name")
	}
	expected := shortName + "$"
	for _, entry := range entries {
		if Matches(entry.Realm, entry.Components, realm, []string{expected}) {
			return selectIdentity([]string{expected}, realm, "hostname", false)
		}
	}
	candidates := make(map[string]struct{})
	for _, entry := range entries {
		if !strings.EqualFold(entry.Realm, realm) || len(entry.Components) != 1 {
			continue
		}
		name := entry.Components[0]
		if len(name) < 2 || !strings.HasSuffix(name, "$") || strings.ContainsAny(name[:len(name)-1], "/@$\\\x00") || hasWhitespace(name) {
			continue
		}
		candidates[strings.ToUpper(name)] = struct{}{}
	}
	if len(candidates) == 0 {
		return Selection{}, fmt.Errorf("keytab has no machine-account principal in the AD realm; configure kerberos.principal")
	}
	if len(candidates) != 1 {
		return Selection{}, fmt.Errorf("keytab has ambiguous machine-account principals; configure kerberos.principal")
	}
	for name := range candidates {
		return selectIdentity([]string{name}, realm, "keytab_machine", true)
	}
	return Selection{}, fmt.Errorf("keytab principal selection failed")
}

func ParsePrincipal(explicit, realm string) ([]string, error) {
	name, explicitRealm, ok := strings.Cut(explicit, "@")
	if !ok || name == "" || explicitRealm == "" || strings.ContainsAny(explicit, "\\\x00") || hasWhitespace(explicit) || strings.Contains(explicitRealm, "@") {
		return nil, fmt.Errorf("kerberos.principal must be a fully qualified principal without escapes")
	}
	components := strings.Split(name, "/")
	for _, component := range components {
		if component == "" {
			return nil, fmt.Errorf("kerberos.principal has an empty component")
		}
	}
	if !strings.EqualFold(explicitRealm, realm) {
		return nil, fmt.Errorf("kerberos.principal realm does not match the AD realm")
	}
	return components, nil
}

func hasWhitespace(value string) bool {
	return strings.IndexFunc(value, unicode.IsSpace) >= 0
}

func usableKey(entry EntryMetadata) bool {
	switch entry.Enctype {
	case 17, 18, 19, 20:
	default:
		return false
	}
	etype, err := crypto.GetEtype(entry.Enctype)
	return err == nil && entry.KeyLength == etype.GetKeyByteSize()
}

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
