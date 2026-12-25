package subidranges

import (
	"context"
	"fmt"
	"strconv"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

const (
	attrSubUIDNumber   = "ipaSubUidNumber"
	attrSubUIDCount    = "ipaSubUidCount"
	attrSubGIDNumber   = "ipaSubGidNumber"
	attrSubGIDCount    = "ipaSubGidCount"
	ldapSyntaxLargeInt = "2.5.5.16"
)

func subIDProfile() directoryquery.Profile {
	return directoryquery.Profile{
		Class: "ipaSubordinateId", ClassOID: "2.16.840.1.113730.3.8.24.4",
		Attributes: map[string]string{
			"ipaOwner":       "2.16.840.1.113730.3.8.23.13",
			attrSubUIDNumber: "2.16.840.1.113730.3.8.23.7", attrSubUIDCount: "2.16.840.1.113730.3.8.23.8",
			attrSubGIDNumber: "2.16.840.1.113730.3.8.23.10", attrSubGIDCount: "2.16.840.1.113730.3.8.23.11",
		},
		Types: map[string]directoryquery.AttributeType{
			"ipaOwner":       {Syntax: "2.5.5.1", OMSyntax: "127", Single: true, ObjectClass: []byte{0x2b, 0x0c, 0x02, 0x87, 0x73, 0x1c, 0x00, 0x85, 0x4a}},
			attrSubUIDNumber: {Syntax: ldapSyntaxLargeInt, OMSyntax: "65", Single: true},
			attrSubUIDCount:  {Syntax: ldapSyntaxLargeInt, OMSyntax: "65", Single: true},
			attrSubGIDNumber: {Syntax: ldapSyntaxLargeInt, OMSyntax: "65", Single: true},
			attrSubGIDCount:  {Syntax: ldapSyntaxLargeInt, OMSyntax: "65", Single: true},
		},
	}
}

// Read loads and validates the complete subordinate ID inventory beneath base.
func Read(ctx context.Context, appLogger *logging.Logger, session directoryquery.Session, base string) ([]Record, error) {
	baseDomain := ldapcache.DomainForDN(base)
	records, err := directoryquery.Read(ctx, appLogger, session, base, subIDProfile(), func(entry *ldap.Entry) (Record, error) {
		return parseRecord(entry, baseDomain)
	})
	if err != nil {
		return nil, fmt.Errorf("read subordinate id census: %w", err)
	}
	return Validate(records)
}

func parseRecord(entry *ldap.Entry, baseDomain string) (Record, error) {
	if entry == nil {
		return Record{}, ErrInvalid
	}
	owner, err := ldapattr.SingleAttribute(entry, "ipaOwner")
	if err != nil {
		return Record{}, fmt.Errorf("read subordinate id owner: %w", err)
	}
	if validationErr := directoryquery.ValidateBase(owner, baseDomain); validationErr != nil {
		return Record{}, ErrInvalid
	}
	var values [4]uint32
	for i, attribute := range [...]string{attrSubUIDNumber, attrSubUIDCount, attrSubGIDNumber, attrSubGIDCount} {
		text, attributeErr := ldapattr.SingleAttribute(entry, attribute)
		if attributeErr != nil {
			return Record{}, fmt.Errorf("read subordinate id attribute %s: %w", attribute, attributeErr)
		}
		value, parseErr := strconv.ParseUint(text, 10, 32)
		if parseErr != nil || strconv.FormatUint(value, 10) != text {
			return Record{}, ErrInvalid
		}
		values[i] = uint32(value)
	}
	record := Record{
		OwnerDN: owner,
		UID:     Range{Start: values[0], Count: values[1]},
		GID:     Range{Start: values[2], Count: values[3]},
	}
	if !record.UID.Valid() || !record.GID.Valid() {
		return Record{}, ErrInvalid
	}
	// Full DN canonicalization, overlap detection, and sorting run once in
	// Validate(records) in Read().
	return record, nil
}
