package domain

import (
	"errors"
	"fmt"
	"sort"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func (d *Domain) cachedPOSIXEntries(class string) ([]*ldap.Entry, bool, error) {
	revision := ldapcache.QueryRevision()
	var entries []*ldap.Entry
	seen := make(map[uint32]struct{})
	seenSIDs := make(map[string]struct{})
	found := false
	err := d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
		if !containsFold(rec.Attributes["objectclass"], class) {
			return nil
		}
		found = true
		entry := recordToEntry(rec)
		attribute := "uidNumber"
		if class == "group" {
			attribute = "gidNumber"
		}
		id, err := ldapattr.POSIXID(entry, attribute)
		if errors.Is(err, ldapattr.ErrMissingMapping) {
			logging.Debugf("[DOMAIN] Excluding non-POSIX enumeration entry: %v", err)
			return nil
		}
		if err != nil {
			return fmt.Errorf("read POSIX ID during cache enumeration: %w", err)
		}
		if _, duplicate := seen[id]; duplicate {
			return &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrAmbiguousMapping}
		}
		seen[id] = struct{}{}
		sid, err := ldapattr.EntrySID(entry)
		if err != nil && !errors.Is(err, ldapattr.ErrMissingMapping) {
			return fmt.Errorf("read SID during cache enumeration: %w", err)
		}
		if err == nil {
			if _, duplicate := seenSIDs[sid]; duplicate {
				return &ldapattr.MappingError{Attribute: "objectSid", Kind: ldapattr.ErrAmbiguousMapping}
			}
			seenSIDs[sid] = struct{}{}
		}
		if class == "user" {
			if !isEligibleListUserRecord(rec) {
				return nil
			}
			if _, err := ldapattr.POSIXID(entry, "gidNumber"); err != nil {
				if errors.Is(err, ldapattr.ErrMissingMapping) {
					logging.Debugf("[DOMAIN] Excluding non-POSIX enumeration entry: %v", err)
					return nil
				}
				return fmt.Errorf("check enumerated user's primary group ID: %w", err)
			}
		}
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return nil, found, withIdentityStoreContextCause(d.queryContext(), err)
	}
	if revision != ldapcache.QueryRevision() {
		return nil, found, &ldapattr.MappingError{Attribute: "enumeration", Kind: ldapattr.ErrInvalidMapping}
	}
	return entries, found, nil
}

// ListPOSIXUsers is distinct from name-only AD enumeration.
func (d *Domain) ListPOSIXUsers() ([]*ldapattr.UserInfo, error) {
	ctx := d.queryContext()
	if _, _, err := d.ensureListUsersIndexFresh(); err != nil {
		return nil, withIdentityStoreContextCause(ctx, err)
	}
	entries, found, err := d.cachedPOSIXEntries("user")
	if err != nil {
		return nil, err
	}
	if !found {
		return withLDAPFailover(d, "POSIX user enumeration", "", func(client *ldapclient.ADClient) ([]*ldapattr.UserInfo, error) {
			return client.ListUsers()
		})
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
	entries, found, err := d.cachedPOSIXEntries("group")
	if err != nil {
		return nil, err
	}
	if !found {
		return withLDAPFailover(d, "POSIX group enumeration", "", func(client *ldapclient.ADClient) ([]*ldapattr.GroupInfo, error) {
			return client.ListGroups()
		})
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
