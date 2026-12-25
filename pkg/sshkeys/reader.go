package sshkeys

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

const publicKeyOID = "1.3.6.1.4.1.24552.500.1.1.1.13"

func auxiliaryProfile() directoryquery.Profile {
	return directoryquery.Profile{
		Class: "ldapPublicKey", ClassOID: "1.3.6.1.4.1.24552.500.1.1.2.0",
		Attributes: map[string]string{"sshPublicKey": publicKeyOID},
	}
}

func userProfile() directoryquery.Profile {
	return directoryquery.Profile{
		Class: "user", ClassOID: "1.2.840.113556.1.5.9",
		Attributes: map[string]string{schema.AttrSAMAccountName: "1.2.840.113556.1.4.221", "sshPublicKey": publicKeyOID},
	}
}

func hostProfile() directoryquery.Profile {
	return directoryquery.Profile{
		Class: "computer", ClassOID: "1.2.840.113556.1.3.30",
		Attributes: map[string]string{
			"dNSHostName": "1.2.840.113556.1.4.619", "sshPublicKey": publicKeyOID,
			"msSFU30Aliases": "1.2.840.113556.1.6.18.1.323",
		},
	}
}

// ReadUsers reads explicit keys under base through a current protected
// machine session, excluding computer entries from the user projection.
func ReadUsers(ctx context.Context, appLogger *logging.Logger, session directoryquery.Session, base string) ([]Record, error) {
	return read(ctx, appLogger, session, base, false)
}

// ReadHosts reads explicit keys and aliases from computer entries under
// base through a current protected machine session.
func ReadHosts(ctx context.Context, appLogger *logging.Logger, session directoryquery.Session, base string) ([]Record, error) {
	return read(ctx, appLogger, session, base, true)
}

func read(ctx context.Context, appLogger *logging.Logger, session directoryquery.Session, base string, host bool) ([]Record, error) {
	if ctx == nil || session == nil {
		return nil, errors.New("SSH source requires context and protected machine session")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start SSH key read: %w", err)
	}
	dc, identity := session.DC(), session.Identity()
	if !session.IsMachine() || !session.Current() || dc == "" || identity == "" {
		return nil, errors.New("SSH source requires a current protected machine session")
	}
	if err := directoryquery.VerifySchema(ctx, session, auxiliaryProfile()); err != nil {
		return nil, fmt.Errorf("verify SSH public key schema: %w", err)
	}
	if !session.Current() || session.DC() != dc || session.Identity() != identity {
		return nil, errors.New("SSH schema source changed")
	}
	profile, nameAttribute, validate := userProfile(), schema.AttrSAMAccountName, Validate
	if host {
		profile, nameAttribute, validate = hostProfile(), "dNSHostName", ValidateHosts
	}
	records, err := directoryquery.Read(ctx, appLogger, session, base, profile, func(entry *ldap.Entry) (projectedRecord, error) {
		return projectRecord(entry, nameAttribute, host)
	})
	if err != nil {
		return nil, fmt.Errorf("read SSH key entries: %w", err)
	}
	result := make([]Record, 0, len(records))
	for _, record := range records {
		if record.include {
			result = append(result, record.record)
		}
	}
	return validate(result)
}

type projectedRecord struct {
	record  Record
	include bool
}

func projectRecord(entry *ldap.Entry, nameAttribute string, host bool) (projectedRecord, error) {
	if entry == nil {
		return projectedRecord{}, ErrInvalid
	}
	// AD computer derives from user; never expose its keys as user keys.
	if !host && slices.ContainsFunc(entry.GetEqualFoldAttributeValues(schema.AttrObjectClass), func(class string) bool {
		return strings.EqualFold(class, "computer")
	}) {
		return projectedRecord{}, nil
	}
	name, err := ldapattr.SingleAttribute(entry, nameAttribute)
	if err != nil {
		return projectedRecord{}, fmt.Errorf("read SSH key entry name: %w", err)
	}
	if !ValidName(name) || host && !ValidHost(name) {
		return projectedRecord{}, ErrInvalid
	}
	item := Record{Name: name}
	if host {
		item.Aliases = entry.GetEqualFoldAttributeValues("msSFU30Aliases")
		if len(item.Aliases) > MaxAliases {
			return projectedRecord{}, ErrTooLarge
		}
	}
	values := entry.GetEqualFoldAttributeValues("sshPublicKey")
	if len(values) > MaxKeys {
		return projectedRecord{}, ErrTooLarge
	}
	item.Keys = make([][]byte, 0, len(values))
	for _, value := range values {
		key, parseErr := Parse(value)
		if parseErr != nil {
			return projectedRecord{}, parseErr
		}
		item.Keys = append(item.Keys, key)
	}
	// Full cross-record validation, deduplication, and sorting run once in
	// read() after projection, avoiding redundant ssh.ParsePublicKey passes.
	return projectedRecord{record: item, include: true}, nil
}
