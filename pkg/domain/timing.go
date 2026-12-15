package domain

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

// CallDurations separates measured cache and LDAP work; the fields need not
// add up to total elapsed time.
type CallDurations struct {
	Cache time.Duration
	LDAP  time.Duration
}

// ListUsersTimed returns ListUsers results and timings that include index refresh work.
func (d *Domain) ListUsersTimed() ([]*ldapattr.UserInfo, CallDurations, error) {
	users, cacheDur, ldapDur, err := d.listUsersWithDurations()
	return users, CallDurations{Cache: cacheDur, LDAP: ldapDur}, err
}

// ListGroupsTimed returns ListGroups results and timings that include index refresh work.
func (d *Domain) ListGroupsTimed() ([]*ldapattr.GroupInfo, CallDurations, error) {
	groups, cacheDur, ldapDur, err := d.listGroupsWithDurations()
	return groups, CallDurations{Cache: cacheDur, LDAP: ldapDur}, err
}

// GetGroupTimed looks up a group by sAMAccountName and measures the cache
// lookup and any LDAP fallback separately.
func (d *Domain) GetGroupTimed(name string) (*ldapattr.GroupInfo, CallDurations, error) {
	start := time.Now()
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, CallDurations{}, errors.New("group name is required")
	}
	group, found, err := d.cachedGroup(schema.AttrSAMAccountName, name)
	dur := CallDurations{Cache: time.Since(start)}
	if found || err != nil {
		return group, dur, err
	}
	read, err := withLDAPFailoverTimed(d, "group lookup for "+name, name, func(client *ldapclient.ADClient) (*ldapattr.GroupInfo, error) {
		return client.GetGroupByName(name)
	})
	dur.LDAP = read.elapsed
	if err != nil {
		return nil, dur, err
	}
	group = normalizeGroupInfoCase(read.value)
	if group != nil && group.DN != "" {
		d.idx.set(idxGroupSAMPrefix, group.Name, group.DN)
		d.idx.setGroupSAMGID(group.Name, group.GID)
		d.idx.setGroupSummaryByGID(group.GID, group.Name, group.Members, group.DN)
		d.watchDN(group.DN)
	}
	return group, dur, nil
}

// GetUserTimed looks up a user by sAMAccountName and measures the cache
// lookup and any LDAP fallback separately.
func (d *Domain) GetUserTimed(name string) (*ldapattr.UserInfo, CallDurations, error) {
	start := time.Now()
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, CallDurations{}, errors.New("username is required")
	}
	user, found, err := d.cachedUser(schema.AttrSAMAccountName, name)
	dur := CallDurations{Cache: time.Since(start)}
	if found || err != nil {
		return user, dur, err
	}
	read, err := withLDAPFailoverTimed(d, "user lookup for "+name, name, func(client *ldapclient.ADClient) (*ldapattr.UserInfo, error) {
		return client.GetUserByName(name)
	})
	dur.LDAP = read.elapsed
	if err != nil {
		return nil, dur, err
	}
	user = normalizeUserInfoCase(read.value)
	if user != nil && user.DN != "" {
		d.idx.set(idxUserSAMPrefix, user.Username, user.DN)
		d.watchDN(user.DN)
	}
	return user, dur, nil
}

// GetUserByUIDTimed looks up a user by explicit uidNumber and measures the
// cache lookup and any LDAP fallback separately.
func (d *Domain) GetUserByUIDTimed(uid uint32) (*ldapattr.UserInfo, CallDurations, error) {
	if err := ldapattr.ValidatePOSIXID(uid, attrUIDNumber); err != nil {
		return nil, CallDurations{}, fmt.Errorf("validate numeric user lookup: %w", err)
	}
	start := time.Now()
	user, found, err := d.cachedUser(attrUIDNumber, strconv.FormatUint(uint64(uid), 10))
	dur := CallDurations{Cache: time.Since(start)}
	if found || err != nil {
		return user, dur, err
	}
	read, err := withLDAPFailoverTimed(d, fmt.Sprintf("user lookup for uid %d", uid), strconv.FormatUint(uint64(uid), 10), func(client *ldapclient.ADClient) (*ldapattr.UserInfo, error) {
		return client.GetUserByUID(uid)
	})
	dur.LDAP = read.elapsed
	if err != nil {
		return nil, dur, err
	}
	user = normalizeUserInfoCase(read.value)
	if user != nil && user.DN != "" {
		d.idx.set(idxUserSAMPrefix, user.Username, user.DN)
		d.idx.setUserUID(user.UID, user.DN)
		d.watchDN(user.DN)
	}
	return user, dur, nil
}

// GetGroupByGIDTimed looks up a group by explicit gidNumber and measures the
// cache lookup and any LDAP fallback separately.
func (d *Domain) GetGroupByGIDTimed(gid uint32) (*ldapattr.GroupInfo, CallDurations, error) {
	if err := ldapattr.ValidatePOSIXID(gid, attrGIDNumber); err != nil {
		return nil, CallDurations{}, fmt.Errorf("validate numeric group lookup: %w", err)
	}
	start := time.Now()
	group, found, err := d.cachedGroup(attrGIDNumber, strconv.FormatUint(uint64(gid), 10))
	dur := CallDurations{Cache: time.Since(start)}
	if found || err != nil {
		return group, dur, err
	}
	read, err := withLDAPFailoverTimed(d, fmt.Sprintf("group lookup for gid %d", gid), strconv.FormatUint(uint64(gid), 10), func(client *ldapclient.ADClient) (*ldapattr.GroupInfo, error) {
		return client.GetGroupByGID(gid)
	})
	dur.LDAP = read.elapsed
	if err != nil {
		return nil, dur, err
	}
	group = normalizeGroupInfoCase(read.value)
	if group != nil && group.DN != "" {
		d.idx.set(idxGroupSAMPrefix, group.Name, group.DN)
		d.idx.setGroupSAMGID(group.Name, group.GID)
		d.idx.setGroupGID(group.GID, group.DN)
		d.idx.setGroupSummaryByGID(group.GID, group.Name, group.Members, group.DN)
		d.watchDN(group.DN)
	}
	return group, dur, nil
}

// GetUserGroupsTimed resolves a user's group GIDs and measures the cache
// lookup and any LDAP fallback separately.
func (d *Domain) GetUserGroupsTimed(username string) ([]uint32, CallDurations, error) {
	ctx := d.queryContext()
	start := time.Now()
	gids, found, err := d.cachedUserGroups(username)
	dur := CallDurations{Cache: time.Since(start)}
	if found || err != nil {
		return gids, dur, err
	}
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return nil, dur, contextErr
	}
	read, err := withLDAPFailoverTimed(d, "user group lookup for "+username, username, func(client *ldapclient.ADClient) ([]uint32, error) {
		return client.GetUserGroups(username)
	})
	gids, dur.LDAP = read.value, read.elapsed
	if err != nil {
		return gids, dur, err
	}
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return nil, dur, contextErr
	}
	d.idx.setUserGroupsBySAM(username, gids)
	return gids, dur, nil
}

func (d *Domain) cachedUserGroups(username string) ([]uint32, bool, error) {
	const memberAttribute = attrMemberOf
	ctx := d.queryContext()
	revision := d.LDAPCacheState().QueryRevision()
	users, err := d.cachedIdentityEntries(objectClassUser, schema.AttrSAMAccountName, strings.TrimSpace(username))
	if err != nil || len(users) == 0 {
		return nil, false, err
	}
	user, entryErr := ldapattr.SingleEntry(users, schema.AttrSAMAccountName)
	if entryErr != nil {
		return nil, true, fmt.Errorf("select cached user for group lookup: %w", entryErr)
	}
	if rangeErr := ldapattr.RejectRangedAttributes(user, memberAttribute); rangeErr != nil {
		return nil, true, fmt.Errorf("check cached user membership completeness: %w", rangeErr)
	}
	memberOf := user.GetEqualFoldAttributeValues(memberAttribute)
	if memberOf == nil {
		return nil, false, nil
	}
	memberNames, err := parseCachedMemberNames(memberOf)
	if err != nil {
		return nil, true, err
	}
	gids, found, err := d.cachedMemberGIDs(ctx, memberOf, memberNames)
	if err != nil || !found {
		return nil, found, err
	}
	if revision != d.LDAPCacheState().QueryRevision() {
		return nil, true, &ldapattr.MappingError{Attribute: memberAttribute, Kind: ldapattr.ErrInvalidMapping}
	}
	if err := ldapContextError(ctx); err != nil {
		return nil, true, err
	}
	return gids, true, nil
}

func (d *Domain) cachedMemberGIDs(ctx context.Context, memberOf []string, memberNames []*ldap.DN) ([]uint32, bool, error) {
	gids := make([]uint32, 0, len(memberOf))
	seen := make(map[uint32]*ldap.DN, len(memberOf))
	for i, dn := range memberOf {
		entry, found, err := d.cachedMembershipEntry(ctx, dn, memberNames[i])
		if err != nil || !found {
			return nil, err != nil, err
		}
		gid, include, err := cachedMembershipGID(d.logger, entry)
		if err != nil {
			return nil, true, err
		}
		if !include {
			continue
		}
		switch other := seen[gid]; {
		case other == nil:
		case other.EqualFold(memberNames[i]):
			continue
		default:
			return nil, true, &ldapattr.MappingError{Attribute: attrGIDNumber, Kind: ldapattr.ErrAmbiguousMapping}
		}
		found, err = d.verifyCachedMembershipGID(entry, gid)
		if err != nil || !found {
			return nil, err != nil, err
		}
		seen[gid] = memberNames[i]
		gids = append(gids, gid)
		d.watchDN(dn)
	}
	return gids, true, nil
}

func (d *Domain) verifyCachedMembershipGID(entry *ldap.Entry, gid uint32) (bool, error) {
	mapped, found, err := d.cachedMappedEntry(objectClassGroup, attrGIDNumber, strconv.FormatUint(uint64(gid), 10))
	if err != nil || !found {
		return found, err
	}
	if err := ldapattr.SameIdentity(entry, mapped, attrGIDNumber); err != nil {
		return true, fmt.Errorf("verify cached membership GID mapping: %w", err)
	}
	return true, nil
}

func (d *Domain) cachedMembershipEntry(ctx context.Context, dn string, memberName *ldap.DN) (*ldap.Entry, bool, error) {
	rec, found, err := d.LDAPCacheState().LoadObjectRecordByDNFromStoreContext(ctx, d.identityStore(), dn, d.cfg.Metrics)
	if err != nil {
		return nil, false, fmt.Errorf("cached group mapping: %w", withIdentityStoreContextCause(ctx, err))
	}
	if !found {
		return nil, false, nil
	}
	recordDN, err := ldap.ParseDN(rec.DN)
	if err != nil || !memberName.EqualFold(recordDN) || !strings.EqualFold(ldapcache.DomainForDN(rec.DN), d.dnsDomain) {
		return nil, false, &ldapattr.MappingError{Attribute: attrMemberOf, Kind: ldapattr.ErrInvalidMapping}
	}
	if !containsFold(rec.Attributes["objectclass"], objectClassGroup) {
		return nil, false, &ldapattr.MappingError{Attribute: attrObjectClass, Kind: ldapattr.ErrInvalidMapping}
	}
	return recordToEntry(rec), true, nil
}

func cachedMembershipGID(appLogger *logging.Logger, entry *ldap.Entry) (uint32, bool, error) {
	if err := ldapattr.RejectRangedAttributes(entry, attrGroupType, attrGIDNumber); err != nil {
		return 0, false, fmt.Errorf("check cached group attribute completeness: %w", err)
	}
	securityEnabled, err := cachedMembershipGroupType(entry)
	if err != nil || !securityEnabled {
		return 0, false, err
	}
	gid, err := ldapattr.POSIXID(entry, attrGIDNumber)
	if errors.Is(err, ldapattr.ErrMissingMapping) {
		appLogger.Debugf("[DOMAIN] Excluding non-POSIX membership: %v", err)
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("read GID from cached membership: %w", err)
	}
	return gid, true, nil
}

// Validate the full list before a group cache miss can trigger LDAP fallback.
func parseCachedMemberNames(dns []string) ([]*ldap.DN, error) {
	parsedNames := make([]*ldap.DN, 0, len(dns))
	for _, dn := range dns {
		parsed, err := ldap.ParseDN(dn)
		if err != nil || len(parsed.RDNs) == 0 {
			return nil, &ldapattr.MappingError{Attribute: attrMemberOf, Kind: ldapattr.ErrInvalidMapping}
		}
		parsedNames = append(parsedNames, parsed)
	}
	return parsedNames, nil
}

func cachedMembershipGroupType(entry *ldap.Entry) (bool, error) {
	value, err := ldapattr.SingleAttribute(entry, attrGroupType)
	if errors.Is(err, ldapattr.ErrMissingMapping) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read cached membership group type: %w", err)
	}
	enabled, err := ldapattr.GroupTypeSecurityEnabled(value)
	if err != nil {
		return enabled, fmt.Errorf("decode cached group's security flag: %w", err)
	}
	return enabled, nil
}
