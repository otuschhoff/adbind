package domain

import (
	"errors"
	"fmt"
	"sort"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

func (d *Domain) cachedPOSIXEntries(class string) ([]*ldap.Entry, bool, error) {
	revision := d.LDAPCacheState().QueryRevision()
	var entries []*ldap.Entry
	seen := make(map[uint32]struct{})
	seenSIDs := make(map[string]struct{})
	found := false
	attribute := posixEnumerationAttribute(class)
	err := d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
		if !containsFold(rec.Attributes["objectclass"], class) {
			return nil
		}
		found = true
		entry := recordToEntry(rec)
		id, err := ldapattr.POSIXID(entry, attribute)
		if errors.Is(err, ldapattr.ErrMissingMapping) {
			d.logger.Debugf("[DOMAIN] Excluding non-POSIX enumeration entry: %v", err)
			return nil
		}
		if err != nil {
			return fmt.Errorf("read POSIX ID during cache enumeration: %w", err)
		}
		if _, duplicate := seen[id]; duplicate {
			return &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrAmbiguousMapping}
		}
		seen[id] = struct{}{}
		if sidErr := rememberPOSIXEntrySID(entry, seenSIDs); sidErr != nil {
			return sidErr
		}
		eligible, err := eligibleCachedPOSIXEntry(d.logger, class, rec, entry)
		if err != nil || !eligible {
			return err
		}
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return nil, found, withIdentityStoreContextCause(d.queryContext(), err)
	}
	if revision != d.LDAPCacheState().QueryRevision() {
		return nil, found, &ldapattr.MappingError{Attribute: "enumeration", Kind: ldapattr.ErrInvalidMapping}
	}
	return entries, found, nil
}

func posixEnumerationAttribute(class string) string {
	if class == objectClassGroup {
		return attrGIDNumber
	}
	return attrUIDNumber
}

func rememberPOSIXEntrySID(entry *ldap.Entry, seen map[string]struct{}) error {
	sid, err := ldapattr.EntrySID(entry)
	if errors.Is(err, ldapattr.ErrMissingMapping) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read SID during cache enumeration: %w", err)
	}
	if _, duplicate := seen[sid]; duplicate {
		return &ldapattr.MappingError{Attribute: schema.AttrObjectSID, Kind: ldapattr.ErrAmbiguousMapping}
	}
	seen[sid] = struct{}{}
	return nil
}

func eligibleCachedPOSIXEntry(appLogger *logging.Logger, class string, rec ldapcache.ObjectRecord, entry *ldap.Entry) (bool, error) {
	if class != objectClassUser {
		return true, nil
	}
	if !isEligibleListUserRecord(rec) {
		return false, nil
	}
	_, err := ldapattr.POSIXID(entry, attrGIDNumber)
	if errors.Is(err, ldapattr.ErrMissingMapping) {
		appLogger.Debugf("[DOMAIN] Excluding non-POSIX enumeration entry: %v", err)
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check enumerated user's primary group ID: %w", err)
	}
	return true, nil
}

// ListPOSIXUsers is distinct from name-only AD enumeration.
func (d *Domain) ListPOSIXUsers() ([]*ldapattr.UserInfo, error) {
	ctx := d.queryContext()
	if _, _, err := d.ensureListUsersIndexFresh(); err != nil {
		return nil, withIdentityStoreContextCause(ctx, err)
	}
	entries, found, err := d.cachedPOSIXEntries(objectClassUser)
	if err != nil {
		return nil, err
	}
	if !found {
		read, err := withLDAPFailoverTimed(d, "POSIX user enumeration", "", func(client *ldapclient.ADClient) ([]*ldapattr.UserInfo, error) {
			return client.ListUsers()
		})
		return read.value, err
	}
	users := make([]*ldapattr.UserInfo, 0, len(entries))
	for _, entry := range entries {
		if err := ldapContextError(ctx); err != nil {
			return nil, err
		}
		user, err := ldapattr.EntryToUserInfoWithHomeDirBase(entry, d.cfg.HomeDirBasePath)
		if err != nil {
			return nil, fmt.Errorf("decode enumerated POSIX user: %w", err)
		}
		users = append(users, normalizeUserInfoCase(user))
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	if err := ldapContextError(ctx); err != nil {
		return nil, err
	}
	return users, nil
}

// ListPOSIXGroups refreshes the group index as needed, then uses cached POSIX
// group records if present or queries LDAP otherwise. It does not certify completeness.
func (d *Domain) ListPOSIXGroups() ([]*ldapattr.GroupInfo, error) {
	ctx := d.queryContext()
	if _, _, err := d.ensureListGroupsIndexFresh(); err != nil {
		return nil, withIdentityStoreContextCause(ctx, err)
	}
	entries, found, err := d.cachedPOSIXEntries(objectClassGroup)
	if err != nil {
		return nil, err
	}
	if !found {
		read, err := withLDAPFailoverTimed(d, "POSIX group enumeration", "", func(client *ldapclient.ADClient) ([]*ldapattr.GroupInfo, error) {
			return client.ListGroups()
		})
		return read.value, err
	}
	groups := make([]*ldapattr.GroupInfo, 0, len(entries))
	for _, entry := range entries {
		if err := ldapContextError(ctx); err != nil {
			return nil, err
		}
		group, err := ldapattr.EntryToGroupInfo(entry)
		if err != nil {
			return nil, fmt.Errorf("decode enumerated POSIX group: %w", err)
		}
		groups = append(groups, normalizeGroupInfoCase(group))
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
	if err := ldapContextError(ctx); err != nil {
		return nil, err
	}
	return groups, nil
}
