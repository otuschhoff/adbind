package ldapread

import (
	"fmt"

	"github.com/otuschhoff/ldap/v3"
)

const (
	completeEntryOverhead = 128
	completeAttrOverhead  = 96
	completeValueOverhead = 32
)

func entryBytes(entry *ldap.Entry) (int, error) {
	size := len(entry.DN) + completeEntryOverhead
	for _, attr := range entry.Attributes {
		if attr == nil {
			return 0, fmt.Errorf("%w: complete LDAP search returned nil attribute", ErrMalformed)
		}
		size += len(attr.Name) + completeAttrOverhead
		for _, value := range attr.Values {
			size += len(value) + completeValueOverhead
		}
		for _, value := range attr.ByteValues {
			size += len(value) + completeValueOverhead
		}
	}
	return size, nil
}
