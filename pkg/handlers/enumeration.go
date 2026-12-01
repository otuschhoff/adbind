package handlers

import (
	"strings"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func validateEnumerationName(name string) error {
	if strings.TrimSpace(name) == "" {
		return &ldapattr.MappingError{Attribute: schema.AttrSAMAccountName, Kind: ldapattr.ErrInvalidMapping}
	}
	return nil
}

func claimEnumerationID(seen map[uint32]struct{}, id uint32, attribute string) error {
	if _, duplicate := seen[id]; duplicate {
		return &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrAmbiguousMapping}
	}
	seen[id] = struct{}{}
	return nil
}
