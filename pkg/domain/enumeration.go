package domain

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/ldap/v3"
)

const inventoryQuerySeconds = 20

// ListUsers lists eligible users using refreshed indexes and cached records.
// Indexed results can contain only usernames; this is not a complete POSIX inventory.
func (d *Domain) ListUsers() ([]*ldapattr.UserInfo, error) {
	users, _, _, err := d.listUsersWithDurations()
	return users, err
}

func (d *Domain) listUsersWithDurations() ([]*ldapattr.UserInfo, time.Duration, time.Duration, error) {
	ctx := d.queryContext()
	refreshCacheDur, refreshLDAPDur, refreshErr := d.ensureListUsersIndexFresh()
	if refreshErr != nil {
		return nil, refreshCacheDur, refreshLDAPDur, withIdentityStoreContextCause(ctx, refreshErr)
	}
	cacheBase := refreshCacheDur
	ldapBase := refreshLDAPDur

	sams, err := d.idx.listEligibleUserSAMsContext(ctx)
	if err != nil {
		return nil, cacheBase, ldapBase, withIdentityStoreContextCause(ctx, err)
	}
	users, err := cachedEnumerationNames(ctx, sams, func(sam string) *ldapattr.UserInfo {
		return &ldapattr.UserInfo{Username: sam}
	})
	if err != nil || len(users) != 0 {
		return users, cacheBase, ldapBase, err
	}

	users, err = d.listUsersFromCachedObjects(ctx)
	if err != nil || len(users) != 0 {
		return users, cacheBase, ldapBase, err
	}
	return d.listUsersFromLDAPWithDurations(ctx, cacheBase, ldapBase)
}

func (d *Domain) listUsersFromCachedObjects(ctx context.Context) ([]*ldapattr.UserInfo, error) {
	users := make([]*ldapattr.UserInfo, 0)
	err := d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
		if !containsFold(rec.Attributes["objectclass"], objectClassUser) {
			return nil
		}
		if !isEligibleListUserRecord(rec) {
			if sam := firstNonEmpty(rec.Attributes[attrKeySAMAccountName]); sam != "" {
				d.idx.clearListUserSAM(sam)
			}
			return nil
		}
		user := recordToUser(d.logger, rec, d.cfg.HomeDirBasePath)
		if user == nil || user.Username == "" {
			return nil
		}
		users = append(users, user)
		d.idx.set(idxUserSAMPrefix, user.Username, rec.DN)
		d.idx.setListUserSAM(user.Username, rec.DN)
		d.watchDN(rec.DN)
		return nil
	})
	if err != nil {
		return nil, withIdentityStoreContextCause(ctx, err)
	}
	if len(users) == 0 {
		return users, nil
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return nil, contextErr
	}
	return users, nil
}

func (d *Domain) listUsersFromLDAPWithDurations(ctx context.Context, cacheDur, ldapBase time.Duration) ([]*ldapattr.UserInfo, time.Duration, time.Duration, error) {
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return nil, cacheDur, ldapBase, contextErr
	}
	client, release := d.pickClient()
	defer release()
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return nil, cacheDur, ldapBase, contextErr
	}
	if client == nil {
		return nil, cacheDur, ldapBase, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	ldapStart := time.Now()
	users, err := d.listEligibleUsersFromLDAP(client)
	ldapDur := ldapBase + time.Since(ldapStart)
	if err != nil {
		return nil, cacheDur, ldapDur, withIdentityStoreContextCause(ctx, err)
	}
	verified := make([]*ldapattr.UserInfo, 0, len(users))
	for _, user := range users {
		if err := ldapContextError(ctx); err != nil {
			return nil, cacheDur, ldapDur, err
		}
		if user == nil {
			continue
		}
		if user.DN != "" {
			d.idx.set(idxUserSAMPrefix, user.Username, user.DN)
			d.idx.setListUserSAM(user.Username, user.DN)
			d.watchDN(user.DN)
		}
		verified = append(verified, &ldapattr.UserInfo{Username: user.Username})
	}
	sort.Slice(verified, func(i, j int) bool { return verified[i].Username < verified[j].Username })
	if err := ldapContextError(ctx); err != nil {
		return nil, cacheDur, ldapDur, err
	}
	return verified, cacheDur, ldapDur, nil
}

func (d *Domain) listEligibleUsersFromLDAP(client *ldapclient.ADClient) ([]*ldapattr.UserInfo, error) {
	ctx := d.queryContext()
	req := &ldap.SearchRequest{
		BaseDN:       d.baseDN,
		Scope:        ldap.ScopeWholeSubtree,
		DerefAliases: ldap.NeverDerefAliases,
		SizeLimit:    0,
		TimeLimit:    inventoryQuerySeconds,
		TypesOnly:    false,
		Filter:       "(&(objectClass=user)(objectCategory=person))",
		Attributes:   []string{schema.AttrSAMAccountName, attrUIDNumber, attrGIDNumber, "displayName", "cn", "homeDirectory", "unixHomeDirectory", "loginShell", schema.AttrObjectSID, attrObjectClass, "objectCategory", "whenChanged", "uSNChanged", "uSNCreated"},
	}

	entries, err := client.SearchWithPaging(req)
	if err != nil {
		return nil, fmt.Errorf("page through directory users: %w", err)
	}
	if len(entries) == 0 {
		return nil, nil
	}

	totalEntries := len(entries)
	eligible := 0
	seenUsers := make(map[string]struct{}, len(entries))
	users := make([]*ldapattr.UserInfo, 0, len(entries))
	for _, entry := range entries {
		if err := ldapContextError(ctx); err != nil {
			return nil, err
		}
		if entry == nil {
			continue
		}
		attrs := entryAttrsToLowerMap(entry)
		rec := ldapcache.ObjectRecord{DN: entry.DN, Attributes: attrs}
		if !d.admitEnumeratedUser(entry, rec) {
			continue
		}
		eligible++

		sam := strings.ToLower(strings.TrimSpace(firstNonEmpty(attrs[attrKeySAMAccountName])))
		dn := strings.TrimSpace(entry.DN)
		if sam == "" || dn == "" {
			continue
		}
		if _, seen := seenUsers[sam]; !seen {
			users = append(users, &ldapattr.UserInfo{Username: sam, DN: dn})
			seenUsers[sam] = struct{}{}
		}
	}

	d.logger.Debugf("[DOMAIN] LIST_USERS LDAP phase stats total_entries=%d eligible=%d returned=%d",
		totalEntries, eligible, len(users))

	sort.Slice(users, func(i, j int) bool {
		return users[i].Username < users[j].Username
	})
	if err := ldapContextError(ctx); err != nil {
		return nil, err
	}
	return users, nil
}

func (d *Domain) admitEnumeratedUser(entry *ldap.Entry, rec ldapcache.ObjectRecord) bool {
	if !isEligibleListUserWithPOSIXRecord(rec) {
		if sam := firstNonEmpty(rec.Attributes[attrKeySAMAccountName]); sam != "" {
			d.idx.clearListUserSAM(sam)
		}
		return false
	}
	d.cfg.CacheWriter.SaveEntry(d.dnsDomain, entry)
	d.idx.MaybeIndexRecord(rec)
	return true
}

// ListGroups lists groups using refreshed indexes and cached records. Results
// can be name-only or summaries rather than complete POSIX group records.
func (d *Domain) ListGroups() ([]*ldapattr.GroupInfo, error) {
	groups, _, _, err := d.listGroupsWithDurations()
	return groups, err
}

func cachedEnumerationNames[T any](ctx context.Context, sams []string, project func(string) T) ([]T, error) {
	if len(sams) == 0 {
		return nil, nil
	}
	entries := make([]T, 0, len(sams))
	for _, sam := range sams {
		if err := ldapContextError(ctx); err != nil {
			return nil, err
		}
		if sam != "" {
			entries = append(entries, project(sam))
		}
	}
	return finishCachedEnumeration(ctx, entries)
}

func finishCachedEnumeration[T any](ctx context.Context, entries []T) ([]T, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	if err := ldapContextError(ctx); err != nil {
		return nil, err
	}
	return entries, nil
}

func (d *Domain) enumerateMemoryGroupNames(ctx context.Context) ([]*ldapattr.GroupInfo, error) {
	if d.idx.activeStore() != nil {
		return nil, nil
	}
	sams, err := d.idx.listEligibleGroupSAMsContext(ctx)
	if err != nil {
		return nil, withIdentityStoreContextCause(ctx, err)
	}
	return cachedEnumerationNames(ctx, sams, func(sam string) *ldapattr.GroupInfo {
		return &ldapattr.GroupInfo{Name: sam}
	})
}

func (d *Domain) enumerateGroupSummaries(ctx context.Context, summaries []groupGIDSummary) ([]*ldapattr.GroupInfo, error) {
	groups := make([]*ldapattr.GroupInfo, 0, len(summaries))
	for _, summary := range summaries {
		if err := ldapContextError(ctx); err != nil {
			return nil, err
		}
		if summary.SAM == "" {
			continue
		}
		members := summary.Members
		if len(members) == 0 && summary.MemberCount > 0 {
			members = make([]string, summary.MemberCount)
		}
		groups = append(groups, &ldapattr.GroupInfo{
			Name:    summary.SAM,
			GID:     summary.GID,
			Members: append([]string(nil), members...),
			DN:      summary.DN,
		})
		if summary.DN != "" {
			d.idx.set(idxGroupSAMPrefix, summary.SAM, summary.DN)
			d.watchDN(summary.DN)
		}
	}
	return finishCachedEnumeration(ctx, groups)
}

func (d *Domain) listGroupsWithDurations() ([]*ldapattr.GroupInfo, time.Duration, time.Duration, error) {
	ctx := d.queryContext()
	refreshCacheDur, refreshLDAPDur, refreshErr := d.ensureListGroupsIndexFresh()
	if refreshErr != nil {
		return nil, refreshCacheDur, refreshLDAPDur, withIdentityStoreContextCause(ctx, refreshErr)
	}
	cacheBase := refreshCacheDur
	ldapBase := refreshLDAPDur

	groups, err := d.enumerateMemoryGroupNames(ctx)
	if err != nil || len(groups) != 0 {
		return groups, cacheBase, ldapBase, err
	}

	summaries, err := d.idx.listGroupSummariesContext(ctx)
	if err != nil {
		return nil, cacheBase, ldapBase, withIdentityStoreContextCause(ctx, err)
	}
	groups, err = d.enumerateGroupSummaries(ctx, summaries)
	if err != nil || len(groups) != 0 {
		return groups, cacheBase, ldapBase, err
	}

	groups, err = d.listGroupsFromCachedObjects(ctx)
	if err != nil || len(groups) != 0 {
		return groups, cacheBase, ldapBase, err
	}
	return d.listGroupsFromLDAPWithDurations(ctx, cacheBase, ldapBase)
}

func (d *Domain) listGroupsFromCachedObjects(ctx context.Context) ([]*ldapattr.GroupInfo, error) {
	groups := make([]*ldapattr.GroupInfo, 0)
	err := d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
		if !containsFold(rec.Attributes["objectclass"], objectClassGroup) {
			return nil
		}
		if !isEligibleListGroupRecord(d.logger, rec) {
			if sam := firstNonEmpty(rec.Attributes[attrKeySAMAccountName]); sam != "" {
				d.idx.clearListGroupSAM(sam)
			}
			return nil
		}
		group := recordToGroup(d.logger, rec)
		if group == nil || group.Name == "" {
			return nil
		}
		groups = append(groups, group)
		d.idx.set(idxGroupSAMPrefix, group.Name, rec.DN)
		d.idx.setListGroupSAM(group.Name, rec.DN)
		d.watchDN(rec.DN)
		return nil
	})
	if err != nil {
		return nil, withIdentityStoreContextCause(ctx, err)
	}
	if len(groups) == 0 {
		return groups, nil
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return nil, contextErr
	}
	return groups, nil
}

func (d *Domain) listGroupsFromLDAPWithDurations(ctx context.Context, cacheDur, ldapBase time.Duration) ([]*ldapattr.GroupInfo, time.Duration, time.Duration, error) {
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return nil, cacheDur, ldapBase, contextErr
	}
	client, release := d.pickClient()
	defer release()
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return nil, cacheDur, ldapBase, contextErr
	}
	if client == nil {
		return nil, cacheDur, ldapBase, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	ldapStart := time.Now()
	groups, err := d.listEligibleGroupsFromLDAP(client)
	ldapDur := ldapBase + time.Since(ldapStart)
	if err != nil {
		return nil, cacheDur, ldapDur, withIdentityStoreContextCause(ctx, err)
	}
	verified := make([]*ldapattr.GroupInfo, 0, len(groups))
	for _, group := range groups {
		if err := ldapContextError(ctx); err != nil {
			return nil, cacheDur, ldapDur, err
		}
		if group == nil {
			continue
		}
		if group.DN != "" {
			d.idx.set(idxGroupSAMPrefix, group.Name, group.DN)
			d.idx.setListGroupSAM(group.Name, group.DN)
			d.watchDN(group.DN)
		}
		verified = append(verified, &ldapattr.GroupInfo{Name: group.Name})
	}
	sort.Slice(verified, func(i, j int) bool { return verified[i].Name < verified[j].Name })
	if err := ldapContextError(ctx); err != nil {
		return nil, cacheDur, ldapDur, err
	}
	return verified, cacheDur, ldapDur, nil
}

func (d *Domain) ensureListUsersIndexFresh() (time.Duration, time.Duration, error) {
	if err := d.queryContext().Err(); err != nil {
		return 0, 0, fmt.Errorf("cancel POSIX user enumeration: %w", err)
	}
	cacheStart := time.Now()
	refreshedAt := d.idx.GetListUsersRefreshedAt()
	if !refreshedAt.IsZero() && time.Since(refreshedAt) < d.LDAPCacheState().CurrentPolicy().TTL {
		return time.Since(cacheStart), 0, nil
	}

	candidates := d.orderedLDAPClients()
	if len(candidates) == 0 || candidates[0].client == nil {
		return time.Since(cacheStart), 0, nil
	}

	candidate := candidates[0]
	ldapStart := time.Now()
	if err := d.refreshDC(d.queryContext(), candidate.fqdn, candidate.client); err != nil {
		return time.Since(cacheStart), time.Since(ldapStart), err
	}

	fullAt, err := d.lastFullRefreshAt(candidate.fqdn)
	if err != nil {
		return time.Since(cacheStart), time.Since(ldapStart), err
	}
	if contextErr := d.queryContext().Err(); contextErr != nil {
		return time.Since(cacheStart), time.Since(ldapStart), contextErr
	}
	err = d.idx.SetListUsersRefreshedAt(fullAt)
	return time.Since(cacheStart), time.Since(ldapStart), err
}

func (d *Domain) ensureListGroupsIndexFresh() (time.Duration, time.Duration, error) {
	ctx := d.queryContext()
	if err := ctx.Err(); err != nil {
		return 0, 0, fmt.Errorf("cancel POSIX group enumeration: %w", err)
	}
	cacheStart := time.Now()
	refreshedAt := d.idx.GetListGroupsRefreshedAt()
	if !refreshedAt.IsZero() && time.Since(refreshedAt) < d.LDAPCacheState().CurrentPolicy().TTL {
		return time.Since(cacheStart), 0, nil
	}

	d.mu.Lock()
	if d.listGroupsWarmGate == nil {
		d.listGroupsWarmGate = make(chan struct{}, 1)
	}
	gate := d.listGroupsWarmGate
	d.mu.Unlock()
	select {
	case gate <- struct{}{}:
		defer func() { <-gate }()
	case <-ctx.Done():
		return time.Since(cacheStart), 0, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return time.Since(cacheStart), 0, err
	}

	refreshedAt = d.idx.GetListGroupsRefreshedAt()
	if !refreshedAt.IsZero() && time.Since(refreshedAt) < d.LDAPCacheState().CurrentPolicy().TTL {
		return time.Since(cacheStart), 0, nil
	}

	candidates := d.orderedLDAPClients()
	if len(candidates) == 0 || candidates[0].client == nil {
		return time.Since(cacheStart), 0, nil
	}

	candidate := candidates[0]
	ldapStart := time.Now()
	if err := d.refreshDC(d.queryContext(), candidate.fqdn, candidate.client); err != nil {
		return time.Since(cacheStart), time.Since(ldapStart), err
	}

	fullAt, err := d.lastFullRefreshAt(candidate.fqdn)
	if err != nil {
		return time.Since(cacheStart), time.Since(ldapStart), err
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return time.Since(cacheStart), time.Since(ldapStart), contextErr
	}
	err = d.idx.SetListGroupsRefreshedAt(fullAt)
	if err == nil {
		d.listGroupsWarmed = true
	}
	return time.Since(cacheStart), time.Since(ldapStart), err
}

func (d *Domain) listEligibleGroupsFromLDAP(client *ldapclient.ADClient) ([]*ldapattr.GroupInfo, error) {
	ctx := d.queryContext()
	req := &ldap.SearchRequest{
		BaseDN:       d.baseDN,
		Scope:        ldap.ScopeWholeSubtree,
		DerefAliases: ldap.NeverDerefAliases,
		SizeLimit:    0,
		TimeLimit:    inventoryQuerySeconds,
		TypesOnly:    false,
		Filter:       "(objectClass=group)",
		Attributes:   []string{schema.AttrSAMAccountName, attrGIDNumber, attrGroupType, attrMember, schema.AttrObjectSID, attrObjectClass, "whenChanged", "uSNChanged", "uSNCreated"},
	}

	entries, err := client.SearchWithPaging(req)
	if err != nil {
		return nil, fmt.Errorf("page through directory groups: %w", err)
	}
	if len(entries) == 0 {
		return nil, nil
	}

	groups := make([]*ldapattr.GroupInfo, 0, len(entries))
	for _, entry := range entries {
		if err := ldapContextError(ctx); err != nil {
			return nil, err
		}
		if entry == nil {
			continue
		}
		group, ok, err := d.enumeratedGroup(entry)
		if err != nil {
			return nil, err
		}
		if ok {
			groups = append(groups, group)
		}
	}

	sort.Slice(groups, func(i, j int) bool {
		return groups[i].Name < groups[j].Name
	})
	if err := ldapContextError(ctx); err != nil {
		return nil, err
	}
	return groups, nil
}

func (d *Domain) enumeratedGroup(entry *ldap.Entry) (*ldapattr.GroupInfo, bool, error) {
	attrs := entryAttrsToLowerMap(entry)
	rec := ldapcache.ObjectRecord{DN: entry.DN, Attributes: attrs}
	if !isEligibleListGroupRecord(d.logger, rec) {
		if sam := firstNonEmpty(attrs[attrKeySAMAccountName]); sam != "" {
			d.idx.clearListGroupSAM(sam)
		}
		return nil, false, nil
	}
	d.cfg.CacheWriter.SaveEntry(d.dnsDomain, entry)
	d.idx.MaybeIndexRecord(rec)

	group, err := ldapattr.EntryToGroupInfo(entry)
	if err != nil {
		return nil, false, fmt.Errorf("decode directory group during enumeration: %w", err)
	}
	name := strings.TrimSpace(group.Name)
	if name == "" {
		return nil, false, nil
	}
	return &ldapattr.GroupInfo{Name: strings.ToLower(name), DN: strings.TrimSpace(group.DN)}, true, nil
}
