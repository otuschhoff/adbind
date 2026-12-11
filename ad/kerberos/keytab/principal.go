// Package keytab inspects private keytabs without exposing their key material.
package keytab

import (
	"errors"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/ad/internal/keytabfile"
)

type (
	// EntryMetadata describes a keytab entry without exposing key material.
	EntryMetadata = keytabfile.EntryMetadata
	// Selection records the selected principal and its source.
	Selection = keytabfile.Selection
)

// Inspect returns detached metadata from a bounded, private keytab file.
func Inspect(path string) ([]EntryMetadata, error) {
	kt, err := keytabfile.Load(path)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original file policy or decode error.
	}
	defer keytabfile.Erase(kt)
	return keytabfile.Metadata(kt), nil
}

// SelectPrincipal chooses an identity with usable AES keys, preferring explicit configuration and then the hostname.
func SelectPrincipal(entries []EntryMetadata, explicit, shortName, realm string) (Selection, error) {
	return keytabfile.SelectPrincipal(entries, explicit, shortName, realm) //nolint:wrapcheck // Preserve the original selection error.
}

// Matches compares realms and ordered principal components without regard to case.
func Matches(realm string, components []string, otherRealm string, otherComponents []string) bool {
	return keytabfile.Matches(realm, components, otherRealm, otherComponents)
}

// ParsePrincipal accepts a fully qualified, unescaped principal in the given realm.
func ParsePrincipal(explicit, realm string) ([]string, error) {
	return keytabfile.ParsePrincipal(explicit, realm) //nolint:wrapcheck // Preserve the original validation error.
}

// NormalizePrincipal qualifies raw with @UPPER(realm) when raw has no '@',
// validates it via [ParsePrincipal], and returns the canonical
// "<comp1>/<comp2>@<REALM>" form.
func NormalizePrincipal(raw, realm string) (string, error) {
	raw = strings.TrimSpace(raw)
	realm = strings.TrimSpace(realm)
	if raw == "" || realm == "" {
		return "", errors.New("principal and realm are required")
	}
	upperRealm := strings.ToUpper(realm)
	candidate := raw
	if !strings.Contains(raw, "@") {
		candidate = raw + "@" + upperRealm
	}
	components, err := ParsePrincipal(candidate, upperRealm)
	if err != nil {
		return "", err
	}
	return strings.Join(components, "/") + "@" + upperRealm, nil
}

// AccountPrincipals returns deduplicated, order-preserving single-component
// user or machine account principals ("<name>@<REALM>") matching realm
// case-insensitively, excluding multi-component service principals.
func AccountPrincipals(entries []EntryMetadata, realm string) ([]string, error) {
	return keytabfile.AccountPrincipals(entries, realm) //nolint:wrapcheck // Preserve the original enumeration error.
}

// InspectAccountPrincipals inspects the private keytab at path and returns its
// deduplicated single-component account principals for realm along with the
// total number of keytab entries inspected.
func InspectAccountPrincipals(path, realm string) ([]string, int, error) {
	entries, err := Inspect(path)
	if err != nil {
		return nil, 0, fmt.Errorf("inspect keytab: %w", err)
	}
	principals, err := AccountPrincipals(entries, realm)
	if err != nil {
		return nil, len(entries), fmt.Errorf("select keytab account principals: %w", err)
	}
	return principals, len(entries), nil
}
