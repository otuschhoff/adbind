package domain

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

// Cached numeric indexes are hints: check all fresh, domain-scoped identities
// before answering so an overwritten index cannot conceal a duplicate ID.
func (d *Domain) cachedIdentityEntries(class, attribute, value string) ([]*ldap.Entry, error) {
	var entries []*ldap.Entry
	err := d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
		if !containsFold(rec.Attributes["objectclass"], class) {
			return nil
		}
		for _, raw := range rec.Attributes[strings.ToLower(attribute)] {
			match := strings.EqualFold(raw, value)
			if attribute == "sAMAccountName" {
				match = strings.EqualFold(strings.TrimSpace(raw), strings.TrimSpace(value))
			}
			if attribute == "uidNumber" || attribute == "gidNumber" {
				id, err := ldapattr.ParsePOSIXID(raw, attribute)
				match = err == nil && strconv.FormatUint(uint64(id), 10) == value
			}
			if match {
				entries = append(entries, recordToEntry(rec))
				break
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("cached identity lookup: %w", err)
	}
	return entries, nil
}

func (d *Domain) cachedMappedEntry(class, attribute, value string) (*ldap.Entry, bool, error) {
	revision := ldapcache.QueryRevision()
	entries, err := d.cachedIdentityEntries(class, attribute, value)
	if err != nil {
		return nil, false, err
	}
	if len(entries) == 0 {
		return nil, false, nil
	}
	entry, err := ldapattr.SingleEntry(entries, attribute)
	if err != nil {
		return nil, true, err
	}
	idAttribute := "uidNumber"
	if class == "group" {
		idAttribute = "gidNumber"
	}
	id, err := ldapattr.POSIXID(entry, idAttribute)
	if err != nil {
		return nil, true, err
	}
	matches, err := d.cachedIdentityEntries(class, idAttribute, strconv.FormatUint(uint64(id), 10))
	if err != nil {
		return nil, true, err
	}
	reverse, err := ldapattr.SingleEntry(matches, idAttribute)
	if err != nil {
		return nil, true, err
	}
	if err := ldapattr.SameIdentity(entry, reverse, idAttribute); err != nil {
		return nil, true, err
	}
	sid, sidErr := ldapattr.EntrySID(entry)
	if sidErr != nil && !errors.Is(sidErr, ldapattr.ErrMissingMapping) {
		return nil, true, sidErr
	}
	if sidErr == nil {
		sidMatches, err := d.cachedIdentityEntries(class, "objectSid", sid)
		if err != nil {
			return nil, true, err
		}
		forward, err := ldapattr.SingleEntry(sidMatches, "objectSid")
		if err != nil {
			return nil, true, err
		}
		if err := ldapattr.SameIdentity(entry, forward, idAttribute); err != nil {
			return nil, true, err
		}
	}
	if revision != ldapcache.QueryRevision() {
		return nil, true, &ldapattr.MappingError{Attribute: idAttribute, Kind: ldapattr.ErrInvalidMapping}
	}
	if err := d.queryContext().Err(); err != nil {
		return nil, true, err
	}
	return entry, true, nil
}

func (d *Domain) cachedUser(attribute, value string) (*ldapattr.UserInfo, bool, error) {
	entry, found, err := d.cachedMappedEntry("user", attribute, value)
	if err != nil || !found {
		return nil, found, err
	}
	user, err := ldapattr.EntryToUserInfoWithHomeDirBase(entry, d.cfg.HomeDirBasePath)
	if err != nil {
		return nil, true, err
	}
	d.watchDN(entry.DN)
	if err := d.queryContext().Err(); err != nil {
		return nil, true, err
	}
	return normalizeUserInfoCase(user), true, nil
}

func (d *Domain) cachedGroup(attribute, value string) (*ldapattr.GroupInfo, bool, error) {
	entry, found, err := d.cachedMappedEntry("group", attribute, value)
	if err != nil || !found {
		return nil, found, err
	}
	group, err := ldapattr.EntryToGroupInfo(entry)
	if err != nil {
		return nil, true, err
	}
	d.watchDN(entry.DN)
	if err := d.queryContext().Err(); err != nil {
		return nil, true, err
	}
	return normalizeGroupInfoCase(group), true, nil
}
