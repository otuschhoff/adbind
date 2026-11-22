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

// Complete revision-fenced candidates accelerate the authoritative checks.
// Single-value persisted hints never establish identity uniqueness.
func (d *Domain) cachedIdentityEntries(class, attribute, value string) ([]*ldap.Entry, error) {
	if entries, indexed, err := d.indexedIdentityEntries(class, attribute, value); indexed {
		return entries, err
	}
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
		return nil, fmt.Errorf("cached identity lookup: %w", withIdentityStoreContextCause(d.queryContext(), err))
	}
	return entries, nil
}

func (d *Domain) cachedMappedEntry(class, attribute, value string) (entry *ldap.Entry, found bool, err error) {
	revision := ldapcache.QueryRevision()
	store := d.identityStore()
	storeRevision := store.Revision()
	if storeRevision%2 != 0 {
		return nil, true, identityChanged()
	}
	defer func() {
		if err == nil && (revision != ldapcache.QueryRevision() || store != d.identityStore() || storeRevision != store.Revision()) {
			entry, found, err = nil, true, identityChanged()
		}
		if err == nil {
			if cancelErr := ldapContextError(d.queryContext()); cancelErr != nil {
				entry, found, err = nil, true, cancelErr
			}
		}
	}()
	entries, err := d.cachedIdentityEntries(class, attribute, value)
	if err != nil {
		return nil, false, err
	}
	if len(entries) == 0 {
		return nil, false, nil
	}
	entry, err = ldapattr.SingleEntry(entries, attribute)
	if err != nil {
		return nil, true, fmt.Errorf("select cached identity: %w", err)
	}
	idAttribute := "uidNumber"
	if class == "group" {
		idAttribute = "gidNumber"
	}
	id, err := ldapattr.POSIXID(entry, idAttribute)
	if err != nil {
		return nil, true, fmt.Errorf("read cached identity's POSIX ID: %w", err)
	}
	matches, err := d.cachedIdentityEntries(class, idAttribute, strconv.FormatUint(uint64(id), 10))
	if err != nil {
		return nil, true, err
	}
	reverse, err := ldapattr.SingleEntry(matches, idAttribute)
	if err != nil {
		return nil, true, fmt.Errorf("select reverse POSIX mapping: %w", err)
	}
	if err := ldapattr.SameIdentity(entry, reverse, idAttribute); err != nil {
		return nil, true, fmt.Errorf("verify reverse POSIX mapping: %w", err)
	}
	sid, sidErr := ldapattr.EntrySID(entry)
	if sidErr != nil && !errors.Is(sidErr, ldapattr.ErrMissingMapping) {
		return nil, true, fmt.Errorf("read cached identity's SID: %w", sidErr)
	}
	if sidErr == nil {
		sidMatches, err := d.cachedIdentityEntries(class, "objectSid", sid)
		if err != nil {
			return nil, true, err
		}
		forward, err := ldapattr.SingleEntry(sidMatches, "objectSid")
		if err != nil {
			return nil, true, fmt.Errorf("select cached SID mapping: %w", err)
		}
		if err := ldapattr.SameIdentity(entry, forward, idAttribute); err != nil {
			return nil, true, fmt.Errorf("verify cached SID mapping: %w", err)
		}
	}
	if revision != ldapcache.QueryRevision() {
		return nil, true, identityChanged()
	}
	if err := ldapContextError(d.queryContext()); err != nil {
		return nil, true, err
	}
	return entry, true, nil
}

func (d *Domain) cachedUser(attribute, value string) (*ldapattr.UserInfo, bool, error) {
	entry, found, err := d.cachedMappedEntry("user", attribute, value)
	if err != nil || !found {
		return nil, found, err
	}
	if entry == nil {
		return nil, true, identityChanged()
	}
	user, err := ldapattr.EntryToUserInfoWithHomeDirBase(entry, d.cfg.HomeDirBasePath)
	if err != nil {
		return nil, true, fmt.Errorf("decode cached POSIX user: %w", err)
	}
	d.watchDN(entry.DN)
	if err := ldapContextError(d.queryContext()); err != nil {
		return nil, true, err
	}
	return normalizeUserInfoCase(user), true, nil
}

func (d *Domain) cachedGroup(attribute, value string) (*ldapattr.GroupInfo, bool, error) {
	entry, found, err := d.cachedMappedEntry("group", attribute, value)
	if err != nil || !found {
		return nil, found, err
	}
	if entry == nil {
		return nil, true, identityChanged()
	}
	group, err := ldapattr.EntryToGroupInfo(entry)
	if err != nil {
		return nil, true, fmt.Errorf("decode cached POSIX group: %w", err)
	}
	d.watchDN(entry.DN)
	if err := ldapContextError(d.queryContext()); err != nil {
		return nil, true, err
	}
	return normalizeGroupInfoCase(group), true, nil
}
