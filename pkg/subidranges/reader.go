package subidranges

import (
	"context"
	"fmt"
	"strconv"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

var profile = directoryquery.Profile{
	Class: "ipaSubordinateId", ClassOID: "2.16.840.1.113730.3.8.24.4",
	Attributes: map[string]string{
		"ipaOwner":        "2.16.840.1.113730.3.8.23.13",
		"ipaSubUidNumber": "2.16.840.1.113730.3.8.23.7", "ipaSubUidCount": "2.16.840.1.113730.3.8.23.8",
		"ipaSubGidNumber": "2.16.840.1.113730.3.8.23.10", "ipaSubGidCount": "2.16.840.1.113730.3.8.23.11",
	},
	Types: map[string]directoryquery.AttributeType{
		"ipaOwner":        {Syntax: "2.5.5.1", OMSyntax: "127", Single: true, ObjectClass: []byte{0x2b, 0x0c, 0x02, 0x87, 0x73, 0x1c, 0x00, 0x85, 0x4a}},
		"ipaSubUidNumber": {Syntax: "2.5.5.16", OMSyntax: "65", Single: true},
		"ipaSubUidCount":  {Syntax: "2.5.5.16", OMSyntax: "65", Single: true},
		"ipaSubGidNumber": {Syntax: "2.5.5.16", OMSyntax: "65", Single: true},
		"ipaSubGidCount":  {Syntax: "2.5.5.16", OMSyntax: "65", Single: true},
	},
}

// Read loads and validates the complete subordinate ID inventory beneath base.
func Read(ctx context.Context, session directoryquery.Session, base string) ([]Record, error) {
	records, err := directoryquery.Read(ctx, session, base, profile, func(entry *ldap.Entry) (Record, error) {
		owner, err := ldapattr.SingleAttribute(entry, "ipaOwner")
		if err != nil {
			return Record{}, fmt.Errorf("read subordinate id owner: %w", err)
		}
		if validationErr := directoryquery.ValidateBase(owner, ldapcache.DomainForDN(base)); validationErr != nil {
			return Record{}, ErrInvalid
		}
		values := make([]uint32, 0, 4)
		for _, attribute := range []string{"ipaSubUidNumber", "ipaSubUidCount", "ipaSubGidNumber", "ipaSubGidCount"} {
			text, attributeErr := ldapattr.SingleAttribute(entry, attribute)
			if attributeErr != nil {
				return Record{}, fmt.Errorf("read subordinate id attribute %s: %w", attribute, attributeErr)
			}
			value, parseErr := strconv.ParseUint(text, 10, 32)
			if parseErr != nil || strconv.FormatUint(value, 10) != text {
				return Record{}, ErrInvalid
			}
			values = append(values, uint32(value))
		}
		record := Record{OwnerDN: owner, UID: Range{values[0], values[1]}, GID: Range{values[2], values[3]}}
		valid, err := Validate([]Record{record})
		if err != nil {
			return Record{}, err
		}
		return valid[0], nil
	})
	if err != nil {
		return nil, fmt.Errorf("read subordinate id census: %w", err)
	}
	return Validate(records)
}
