package certmapping

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

func certificateProfile() directoryquery.Profile {
	return directoryquery.Profile{
		Class: "user", ClassOID: "1.2.840.113556.1.5.9",
		Attributes:         map[string]string{schema.AttrSAMAccountName: "1.2.840.113556.1.4.221", "userCertificate": "2.5.4.36"},
		Types:              map[string]directoryquery.AttributeType{"userCertificate": {Syntax: "2.5.5.10", OMSyntax: "4", Single: false}},
		PublishedAttribute: "userCertificate", BinaryAttributes: map[string]bool{"usercertificate": true},
	}
}

// Read projects explicit user certificate mappings under base, rejecting
// computer entries and returning no inventory if validation fails.
func Read(ctx context.Context, appLogger *logging.Logger, session directoryquery.Session, base string) ([]Record, error) {
	records, err := directoryquery.Read(ctx, appLogger, session, base, certificateProfile(), func(entry *ldap.Entry) (Record, error) {
		if entry == nil {
			return Record{}, ErrInvalid
		}
		classes := entry.GetEqualFoldAttributeValues(schema.AttrObjectClass)
		hasClass := func(name string) bool {
			return slices.ContainsFunc(classes, func(value string) bool { return strings.EqualFold(value, name) })
		}
		if !hasClass("user") || hasClass("computer") {
			return Record{}, ErrInvalid
		}
		name, err := ldapattr.SingleAttribute(entry, schema.AttrSAMAccountName)
		if err != nil {
			return Record{}, fmt.Errorf("read certificate mapping account name: %w", err)
		}
		certificates := entry.GetEqualFoldRawAttributeValues("userCertificate;binary")
		if len(certificates) == 0 {
			certificates = entry.GetEqualFoldRawAttributeValues("userCertificate")
		}
		if len(certificates) == 0 {
			return Record{}, ErrInvalid
		}
		if len(certificates) > MaxCertificates {
			return Record{}, ErrTooLarge
		}
		// Full DN/X.509 parsing, deduplication, and sorting run once in
		// Validate(records) below, avoiding double x509.ParseCertificate passes.
		return Record{Name: name, OwnerDN: entry.DN, Certificates: certificates}, nil
	})
	if err != nil {
		return nil, fmt.Errorf("read certificate mappings: %w", err)
	}
	return Validate(records)
}
