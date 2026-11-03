package ldapread

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

func entryBytes(entry *ldap.Entry) (int, error) {
	size := len(entry.DN) + 128
	for _, attr := range entry.Attributes {
		if attr == nil {
			return 0, fmt.Errorf("%w: complete LDAP search returned nil attribute", ErrMalformed)
		}
		size += len(attr.Name) + 96
		for _, value := range attr.Values {
			size += len(value) + 32
		}
		for _, value := range attr.ByteValues {
			size += len(value) + 32
		}
	}
	return size, nil
}
