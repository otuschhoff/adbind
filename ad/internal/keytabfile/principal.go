package keytabfile

import (
	"errors"
	"slices"
	"strings"
	"unicode"

	"github.com/otuschhoff/gokrb5/v9/crypto"
)

// Selection identifies the chosen principal and how it was selected.
type Selection struct {
	Principal        string `json:"principal"`
	Source           string `json:"source"`
	HostnameMismatch bool   `json:"hostname_mismatch"`
}

// Matches compares realms and ordered principal components without regard to case.
func Matches(realm string, components []string, otherRealm string, otherComponents []string) bool {
	return strings.EqualFold(realm, otherRealm) && slices.EqualFunc(components, otherComponents, strings.EqualFold)
}

// SelectPrincipal prefers the explicit identity, then the local hostname, then a unique machine account.
// An explicit or hostname match without usable keys does not fall back to another identity.
func SelectPrincipal(entries []EntryMetadata, explicit, shortName, realm string) (Selection, error) {
	realm = strings.ToUpper(strings.TrimSpace(realm))
	if realm == "" || strings.ContainsAny(realm, "/@\\\x00") || hasWhitespace(realm) {
		return Selection{}, errors.New("machine principal selection requires a valid realm")
	}
	if explicit != "" {
		components, err := ParsePrincipal(explicit, realm)
		if err != nil {
			return Selection{}, err
		}
		return selectIdentity(entries, components, realm, Selection{Source: "explicit"})
	}

	shortName, _, _ = strings.Cut(strings.TrimSpace(shortName), ".")
	shortName = strings.ToUpper(shortName)
	if shortName == "" || strings.ContainsAny(shortName, "/@$\\\x00") || hasWhitespace(shortName) {
		return Selection{}, errors.New("machine principal selection requires a valid computer short name")
	}
	expected := []string{shortName + "$"}
	for _, entry := range entries {
		if Matches(entry.Realm, entry.Components, realm, expected) {
			return selectIdentity(entries, expected, realm, Selection{Source: "hostname"})
		}
	}
	return selectMachineAccount(entries, realm)
}

func selectIdentity(entries []EntryMetadata, components []string, realm string, selection Selection) (Selection, error) {
	var found bool
	for _, entry := range entries {
		if !Matches(entry.Realm, entry.Components, realm, components) {
			continue
		}
		found = true
		if UsableKey(entry) {
			selection.Principal = strings.Join(components, "/") + "@" + realm
			return selection, nil
		}
	}
	if found {
		return Selection{}, errors.New("selected keytab principal has no usable AES keys")
	}
	return Selection{}, errors.New("selected principal is absent from keytab")
}

func selectMachineAccount(entries []EntryMetadata, realm string) (Selection, error) {
	// Count identities before checking key usability so an unusable identity can still make the choice ambiguous.
	candidates := make(map[string]struct{})
	for _, entry := range entries {
		if !strings.EqualFold(entry.Realm, realm) || len(entry.Components) != 1 {
			continue
		}
		name := entry.Components[0]
		base, hasSuffix := strings.CutSuffix(name, "$")
		validBase := base != "" && !strings.ContainsAny(base, "/@$\\\x00") && !hasWhitespace(base)
		if !hasSuffix || !validBase {
			continue
		}
		candidates[strings.ToUpper(name)] = struct{}{}
	}
	if len(candidates) == 0 {
		return Selection{}, errors.New("keytab has no machine-account principal in the AD realm; configure kerberos.principal")
	}
	if len(candidates) != 1 {
		return Selection{}, errors.New("keytab has ambiguous machine-account principals; configure kerberos.principal")
	}
	for name := range candidates {
		return selectIdentity(
			entries,
			[]string{name},
			realm,
			Selection{Source: "keytab_machine", HostnameMismatch: true},
		)
	}
	return Selection{}, errors.New("keytab principal selection failed")
}

// ParsePrincipal accepts a fully qualified, unescaped principal in the given realm.
func ParsePrincipal(explicit, realm string) ([]string, error) {
	name, explicitRealm, ok := strings.Cut(explicit, "@")
	if !ok || name == "" || explicitRealm == "" || strings.ContainsAny(explicit, "\\\x00") || hasWhitespace(explicit) || strings.Contains(explicitRealm, "@") {
		return nil, errors.New("kerberos.principal must be a fully qualified principal without escapes")
	}
	components := strings.Split(name, "/")
	if slices.Contains(components, "") {
		return nil, errors.New("kerberos.principal has an empty component")
	}
	if !strings.EqualFold(explicitRealm, realm) {
		return nil, errors.New("kerberos.principal realm does not match the AD realm")
	}
	return components, nil
}

const invalidPrincipalTokenChars = "/@\\\x00"

// AccountPrincipals returns deduplicated, order-preserving single-component
// user or machine account principals ("<name>@<REALM>") from entries matching
// realm case-insensitively, excluding multi-component service principals. It
// returns an error when realm is invalid or no matching account principals
// exist.
func AccountPrincipals(entries []EntryMetadata, realm string) ([]string, error) {
	realm = strings.ToUpper(strings.TrimSpace(realm))
	if !validPrincipalToken(realm) {
		return nil, errors.New("account principal enumeration requires a valid realm")
	}
	seen := make(map[string]struct{})
	var principals []string
	for _, entry := range entries {
		if !strings.EqualFold(entry.Realm, realm) || len(entry.Components) != 1 {
			continue
		}
		name := entry.Components[0]
		if !validPrincipalToken(name) {
			continue
		}
		key := strings.ToLower(name)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		principals = append(principals, name+"@"+realm)
	}
	if len(principals) == 0 {
		return nil, errors.New("keytab has no single-component account principal in the requested realm")
	}
	return principals, nil
}

func validPrincipalToken(value string) bool {
	return value != "" && !strings.ContainsAny(value, invalidPrincipalTokenChars) && !hasWhitespace(value)
}

func hasWhitespace(value string) bool {
	return strings.IndexFunc(value, unicode.IsSpace) >= 0
}

const (
	etypeAES128SHA1   = 17
	etypeAES256SHA1   = 18
	etypeAES128SHA256 = 19
	etypeAES256SHA384 = 20
)

// UsableKey reports whether the entry uses an allowed AES enctype with its exact key length.
func UsableKey(entry EntryMetadata) bool {
	switch entry.Enctype {
	case etypeAES128SHA1, etypeAES256SHA1, etypeAES128SHA256, etypeAES256SHA384:
	default:
		return false
	}
	etype, err := crypto.GetEtype(entry.Enctype)
	if err != nil || etype == nil {
		return false
	}
	return entry.KeyLength == etype.GetKeyByteSize()
}
