package domain

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/ldap/v3"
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
			if matchesCachedIdentityValue(attribute, raw, value) {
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

func matchesCachedIdentityValue(attribute, raw, value string) bool {
	switch attribute {
	case schema.AttrSAMAccountName:
		return strings.EqualFold(strings.TrimSpace(raw), strings.TrimSpace(value))
	case attrUIDNumber, attrGIDNumber:
		id, err := ldapattr.ParsePOSIXID(raw, attribute)
		return err == nil && strconv.FormatUint(uint64(id), 10) == value
	default:
		return strings.EqualFold(raw, value)
	}
}

func (d *Domain) cachedMappedEntry(class, attribute, value string) (*ldap.Entry, bool, error) {
	revision := d.LDAPCacheState().QueryRevision()
	store := d.identityStore()
	storeRevision := store.Revision()
	if storeRevision%2 != 0 {
		return nil, true, identityChanged()
	}
	entry, found, err := d.resolveCachedMappedEntry(class, attribute, value, revision)
	if err != nil {
		return entry, found, err
	}
	if revision != d.LDAPCacheState().QueryRevision() || store != d.identityStore() || storeRevision != store.Revision() {
		return nil, true, identityChanged()
	}
	if err := ldapContextError(d.queryContext()); err != nil {
		return nil, true, err
	}
	return entry, found, nil
}

func (d *Domain) resolveCachedMappedEntry(class, attribute, value string, revision uint64) (*ldap.Entry, bool, error) {
	entries, err := d.cachedIdentityEntries(class, attribute, value)
	if err != nil {
		return nil, false, err
	}
	if len(entries) == 0 {
		return nil, false, nil
	}
	entry, err := ldapattr.SingleEntry(entries, attribute)
	if err != nil {
		return nil, true, fmt.Errorf("select cached identity: %w", err)
	}
	idAttribute := attrUIDNumber
	if class == objectClassGroup {
		idAttribute = attrGIDNumber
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
	if err := d.verifyCachedSIDMapping(entry, class, idAttribute); err != nil {
		return nil, true, err
	}
	if revision != d.LDAPCacheState().QueryRevision() {
		return nil, true, identityChanged()
	}
	if err := ldapContextError(d.queryContext()); err != nil {
		return nil, true, err
	}
	return entry, true, nil
}

func (d *Domain) verifyCachedSIDMapping(entry *ldap.Entry, class, idAttribute string) error {
	sid, err := ldapattr.EntrySID(entry)
	if errors.Is(err, ldapattr.ErrMissingMapping) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read cached identity's SID: %w", err)
	}
	sidMatches, err := d.cachedIdentityEntries(class, schema.AttrObjectSID, sid)
	if err != nil {
		return err
	}
	forward, err := ldapattr.SingleEntry(sidMatches, schema.AttrObjectSID)
	if err != nil {
		return fmt.Errorf("select cached SID mapping: %w", err)
	}
	if err := ldapattr.SameIdentity(entry, forward, idAttribute); err != nil {
		return fmt.Errorf("verify cached SID mapping: %w", err)
	}
	return nil
}

func (d *Domain) cachedUser(attribute, value string) (*ldapattr.UserInfo, bool, error) {
	entry, found, err := d.cachedMappedEntry(objectClassUser, attribute, value)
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
	entry, found, err := d.cachedMappedEntry(objectClassGroup, attribute, value)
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
