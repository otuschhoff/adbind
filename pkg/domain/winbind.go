package domain

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func (d *Domain) GetNetbiosName() (string, error) {
	d.domainMetaMu.RLock()
	if cached := strings.TrimSpace(d.cachedNetbiosName); cached != "" {
		d.domainMetaMu.RUnlock()
		return cached, nil
	}
	d.domainMetaMu.RUnlock()

	var cachedName string
	_ = d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
		if cachedName != "" {
			return nil
		}
		name := strings.TrimSpace(firstNonEmpty(rec.Attributes["netbiosname"]))
		if name == "" {
			return nil
		}
		cachedName = name
		d.watchDN(rec.DN)
		return nil
	})
	if cachedName != "" {
		d.domainMetaMu.Lock()
		d.cachedNetbiosName = cachedName
		d.domainMetaMu.Unlock()
		return cachedName, nil
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	name, err := client.GetNetbiosName()
	if err != nil {
		return "", err
	}
	name = strings.TrimSpace(name)
	if name != "" {
		d.domainMetaMu.Lock()
		d.cachedNetbiosName = name
		d.domainMetaMu.Unlock()
	}
	return name, nil
}

func (d *Domain) GetDomainSID() (SID, error) {
	d.domainMetaMu.RLock()
	if cached := strings.TrimSpace(string(d.cachedDomainSID)); cached != "" {
		d.domainMetaMu.RUnlock()
		return SID(cached), nil
	}
	d.domainMetaMu.RUnlock()

	var cachedSID string
	_ = d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
		if cachedSID != "" {
			return nil
		}
		if !containsFold(rec.Attributes["objectclass"], "domaindns") {
			return nil
		}
		sid := strings.TrimSpace(recordSIDString(rec))
		if sid == "" {
			return nil
		}
		cachedSID = sid
		d.watchDN(rec.DN)
		return nil
	})
	if cachedSID != "" {
		d.domainMetaMu.Lock()
		d.cachedDomainSID = SID(cachedSID)
		d.domainMetaMu.Unlock()
		return SID(cachedSID), nil
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	sid, err := client.GetDomainSID()
	if err != nil {
		return "", err
	}
	sid = strings.TrimSpace(sid)
	if sid != "" {
		d.domainMetaMu.Lock()
		d.cachedDomainSID = SID(sid)
		d.domainMetaMu.Unlock()
	}
	return SID(sid), nil
}

// CheckMachineAccount confirms that the domain SID and the local computer SID can be resolved.
// The handler only supplies a fallback hostname label for the rare case where os.Hostname fails.
func (d *Domain) CheckMachineAccount(hostnameFallback string) (domainSID, computerSID string, err error) {
	sid, err := d.GetDomainSID()
	if err != nil || strings.TrimSpace(string(sid)) == "" {
		return "", "", fmt.Errorf("domain SID unavailable: %w", err)
	}
	domainSID = string(sid)

	hostname, hostErr := os.Hostname()
	if hostErr != nil || strings.TrimSpace(hostname) == "" {
		hostname = strings.TrimSpace(hostnameFallback)
	}
	if hostname == "" {
		return domainSID, "", fmt.Errorf("computer hostname unavailable: %w", hostErr)
	}
	if idx := strings.Index(hostname, "."); idx != -1 {
		hostname = hostname[:idx]
	}
	hostname = strings.ToUpper(hostname)

	computerSID, err = d.GetComputerSID(hostname)
	if err != nil || strings.TrimSpace(computerSID) == "" {
		return string(domainSID), "", fmt.Errorf("computer SID unavailable: %w", err)
	}

	return string(domainSID), computerSID, nil
}

func (d *Domain) AuthenticateUser(username, password string) error {
	return d.authenticateLDAPOnce(d.queryContext(), func(ctx context.Context, client *ldapclient.ADClient) error {
		return client.AuthenticateUserContext(ctx, username, password)
	})
}

func (d *Domain) authenticateLDAPOnce(ctx context.Context, fn func(context.Context, *ldapclient.ADClient) error) error {
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	select {
	case <-d.stopCh:
		return ErrStopped
	default:
	}
	if d.lifecycleCtx != nil {
		stop := context.AfterFunc(d.lifecycleCtx, cancel)
		defer stop()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	clients := d.orderedLDAPClients()
	if len(clients) == 0 {
		d.recoverLDAPContext(ctx)
		clients = d.orderedLDAPClients()
	}
	for _, candidate := range clients {
		attempt, ok := d.router.BeginAttempt(candidate.fqdn, dcrouter.DCRoleLDAP)
		if !ok {
			continue
		}
		err := fn(ctx, candidate.client)
		feedback := err
		d.mu.RLock()
		current := d.dcClients[candidate.fqdn] == candidate.client
		d.mu.RUnlock()
		if ctx.Err() != nil || !current {
			feedback = context.Canceled
		}
		d.router.FinishAttempt(attempt, feedback)
		return err
	}
	return ldap.NewError(ldap.LDAPResultUnavailable, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain))
}

func (d *Domain) ListUsers() ([]*ldapattr.UserInfo, error) {
	users, _, _, err := d.listUsersWithDurations()
	return users, err
}

func (d *Domain) listUsersWithDurations() ([]*ldapattr.UserInfo, time.Duration, time.Duration, error) {
	refreshCacheDur, refreshLDAPDur, refreshErr := d.ensureListUsersIndexFresh()
	if refreshErr != nil {
		return nil, refreshCacheDur, refreshLDAPDur, refreshErr
	}
	cacheBase := refreshCacheDur
	ldapBase := refreshLDAPDur

	if sams := d.idx.ListEligibleUserSAMs(); len(sams) > 0 {
		users := make([]*ldapattr.UserInfo, 0, len(sams))
		for _, sam := range sams {
			if sam == "" {
				continue
			}
			users = append(users, &ldapattr.UserInfo{Username: sam})
		}
		if len(users) > 0 {
			return users, cacheBase, ldapBase, nil
		}
	}

	users := make([]*ldapattr.UserInfo, 0)
	if err := d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
		if !containsFold(rec.Attributes["objectclass"], "user") {
			return nil
		}
		if !isEligibleListUserRecord(rec) {
			if sam := firstNonEmpty(rec.Attributes["samaccountname"]); sam != "" {
				d.idx.clearListUserSAM(sam)
			}
			return nil
		}
		user := recordToUser(rec, d.cfg.HomeDirBasePath)
		if user == nil || user.Username == "" {
			return nil
		}
		users = append(users, user)
		d.idx.set(idxUserSAMPrefix, user.Username, rec.DN)
		d.idx.setListUserSAM(user.Username, rec.DN)
		d.watchDN(rec.DN)
		return nil
	}); err != nil {
		return nil, cacheBase, ldapBase, err
	}
	if len(users) > 0 {
		sort.Slice(users, func(i, j int) bool {
			return users[i].Username < users[j].Username
		})
		return users, cacheBase, ldapBase, nil
	}

	cacheDur := cacheBase

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return nil, cacheDur, ldapBase, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	ldapStart := time.Now()
	users, err := d.listEligibleUsersFromLDAP(client)
	ldapDur := ldapBase + time.Since(ldapStart)
	if err != nil {
		return nil, cacheDur, ldapDur, err
	}
	verified := make([]*ldapattr.UserInfo, 0, len(users))
	for _, user := range users {
		if user == nil || user.DN == "" {
			continue
		}
		rec, found, loadErr := ldapcache.LoadObjectRecordByDN(user.DN)
		if loadErr != nil || !found || !isEligibleListUserRecord(rec) {
			d.idx.clearListUserSAM(user.Username)
			continue
		}
		d.idx.set(idxUserSAMPrefix, user.Username, user.DN)
		d.idx.setListUserSAM(user.Username, user.DN)
		d.watchDN(user.DN)
		verified = append(verified, &ldapattr.UserInfo{Username: user.Username})
	}

	if len(verified) > 0 {
		sort.Slice(verified, func(i, j int) bool {
			return verified[i].Username < verified[j].Username
		})
		return verified, cacheDur, ldapDur, nil
	}

	// Fall back to directly returning LDAP-derived user names if the
	// cache/index revalidation round-trip could not be reconstructed.
	if len(users) > 0 {
		fallback := make([]*ldapattr.UserInfo, 0, len(users))
		seen := make(map[string]struct{}, len(users))
		for _, user := range users {
			if user == nil {
				continue
			}
			username := strings.ToLower(strings.TrimSpace(user.Username))
			if username == "" {
				continue
			}
			if _, ok := seen[username]; ok {
				continue
			}
			fallback = append(fallback, &ldapattr.UserInfo{Username: username})
			seen[username] = struct{}{}
		}
		if len(fallback) > 0 {
			sort.Slice(fallback, func(i, j int) bool {
				return fallback[i].Username < fallback[j].Username
			})
			return fallback, cacheDur, ldapDur, nil
		}
	}

	if sams := d.idx.ListEligibleUserSAMs(); len(sams) > 0 {
		filtered := make([]*ldapattr.UserInfo, 0, len(sams))
		for _, sam := range sams {
			if sam == "" {
				continue
			}
			filtered = append(filtered, &ldapattr.UserInfo{Username: sam})
		}
		if len(filtered) > 0 {
			return filtered, cacheDur, ldapDur, nil
		}
	}

	return nil, cacheDur, ldapDur, nil
}

func (d *Domain) listEligibleUsersFromLDAP(client *ldapclient.ADClient) ([]*ldapattr.UserInfo, error) {
	req := &ldap.SearchRequest{
		BaseDN:       d.baseDN,
		Scope:        ldap.ScopeWholeSubtree,
		DerefAliases: ldap.NeverDerefAliases,
		SizeLimit:    0,
		TimeLimit:    20,
		TypesOnly:    false,
		Filter:       "(&(objectClass=user)(objectCategory=person))",
		Attributes:   []string{"sAMAccountName", "uidNumber", "gidNumber", "displayName", "cn", "homeDirectory", "unixHomeDirectory", "loginShell", "objectSid", "objectClass", "objectCategory", "whenChanged", "uSNChanged", "uSNCreated"},
	}

	entries, err := client.SearchWithPaging(req)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, nil
	}

	totalEntries := len(entries)
	eligible := 0
	seenUsers := make(map[string]struct{}, len(entries))
	users := make([]*ldapattr.UserInfo, 0, len(entries))
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		attrs := entryAttrsToLowerMap(entry)
		rec := ldapcache.ObjectRecord{DN: entry.DN, Attributes: attrs}
		if !isEligibleListUserWithPOSIXRecord(rec) {
			if sam := firstNonEmpty(attrs["samaccountname"]); sam != "" {
				d.idx.clearListUserSAM(sam)
			}
			continue
		}
		eligible++

		ldapcache.SaveEntry(d.dnsDomain, entry)
		d.idx.MaybeIndexRecord(rec)

		sam := strings.ToLower(strings.TrimSpace(firstNonEmpty(attrs["samaccountname"])))
		if sam == "" {
			continue
		}
		dn := strings.TrimSpace(entry.DN)
		if dn == "" {
			continue
		}
		if _, seen := seenUsers[sam]; !seen {
			users = append(users, &ldapattr.UserInfo{Username: sam, DN: dn})
			seenUsers[sam] = struct{}{}
		}
	}

	logging.Debugf("[DOMAIN] LIST_USERS LDAP phase stats total_entries=%d eligible=%d returned=%d",
		totalEntries, eligible, len(users))

	sort.Slice(users, func(i, j int) bool {
		return users[i].Username < users[j].Username
	})
	return users, nil
}

func (d *Domain) ListGroups() ([]*ldapattr.GroupInfo, error) {
	groups, _, _, err := d.listGroupsWithDurations()
	return groups, err
}

func (d *Domain) listGroupsWithDurations() ([]*ldapattr.GroupInfo, time.Duration, time.Duration, error) {
	refreshCacheDur, refreshLDAPDur, refreshErr := d.ensureListGroupsIndexFresh()
	if refreshErr != nil {
		return nil, refreshCacheDur, refreshLDAPDur, refreshErr
	}
	cacheBase := refreshCacheDur
	ldapBase := refreshLDAPDur

	if sams := d.idx.ListEligibleGroupSAMs(); len(sams) > 0 {
		groups := make([]*ldapattr.GroupInfo, 0, len(sams))
		for _, sam := range sams {
			if sam == "" {
				continue
			}
			if d.idx.store != nil {
				dn := d.idx.GetGroupDNBySAM(sam)
				if record, found, err := ldapcache.LoadObjectRecordByDN(dn); err == nil && found {
					group := recordToGroup(record)
					if group != nil {
						groups = append(groups, group)
					}
				}
			} else {
				groups = append(groups, &ldapattr.GroupInfo{Name: sam})
			}
		}
		if len(groups) > 0 {
			return groups, cacheBase, ldapBase, nil
		}
	}

	if summaries := d.idx.ListGroupSummaries(); len(summaries) > 0 {
		groups := make([]*ldapattr.GroupInfo, 0, len(summaries))
		for _, summary := range summaries {
			if summary.SAM == "" {
				continue
			}
			members := summary.Members
			if len(members) == 0 && summary.MemberCount > 0 {
				members = make([]string, summary.MemberCount)
			}
			groups = append(groups, &ldapattr.GroupInfo{
				Name:    summary.SAM,
				Members: append([]string(nil), members...),
				DN:      summary.DN,
			})
			if summary.DN != "" {
				d.idx.set(idxGroupSAMPrefix, summary.SAM, summary.DN)
				d.watchDN(summary.DN)
			}
			if gid := d.idx.GetGroupGIDBySAM(summary.SAM); gid != 0 {
				groups[len(groups)-1].GID = gid
			}
		}
		if len(groups) > 0 {
			return groups, cacheBase, ldapBase, nil
		}
	}

	groups := make([]*ldapattr.GroupInfo, 0)
	if err := d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
		if !containsFold(rec.Attributes["objectclass"], "group") {
			return nil
		}
		if !isEligibleListGroupRecord(rec) {
			if sam := firstNonEmpty(rec.Attributes["samaccountname"]); sam != "" {
				d.idx.clearListGroupSAM(sam)
			}
			return nil
		}
		group := recordToGroup(rec)
		if group == nil || group.Name == "" {
			return nil
		}
		groups = append(groups, group)
		d.idx.set(idxGroupSAMPrefix, group.Name, rec.DN)
		d.idx.setListGroupSAM(group.Name, rec.DN)
		d.watchDN(rec.DN)
		return nil
	}); err != nil {
		return nil, cacheBase, ldapBase, err
	}
	if len(groups) > 0 {
		sort.Slice(groups, func(i, j int) bool {
			return groups[i].Name < groups[j].Name
		})
		return groups, cacheBase, ldapBase, nil
	}

	cacheDur := cacheBase

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return nil, cacheDur, ldapBase, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	ldapStart := time.Now()
	groups, err := d.listEligibleGroupsFromLDAP(client)
	ldapDur := ldapBase + time.Since(ldapStart)
	if err != nil {
		return nil, cacheDur, ldapDur, err
	}
	verified := make([]*ldapattr.GroupInfo, 0, len(groups))
	for _, group := range groups {
		if group == nil || group.DN == "" {
			continue
		}
		rec, found, loadErr := ldapcache.LoadObjectRecordByDN(group.DN)
		if loadErr != nil || !found || !isEligibleListGroupRecord(rec) {
			d.idx.clearListGroupSAM(group.Name)
			continue
		}
		d.idx.set(idxGroupSAMPrefix, group.Name, group.DN)
		d.idx.setListGroupSAM(group.Name, group.DN)
		d.watchDN(group.DN)
		verified = append(verified, &ldapattr.GroupInfo{Name: group.Name})
	}

	if len(verified) > 0 {
		sort.Slice(verified, func(i, j int) bool {
			return verified[i].Name < verified[j].Name
		})
		return verified, cacheDur, ldapDur, nil
	}

	// Fall back to directly returning LDAP-derived group names if the
	// cache/index revalidation round-trip could not be reconstructed.
	if len(groups) > 0 {
		fallback := make([]*ldapattr.GroupInfo, 0, len(groups))
		seen := make(map[string]struct{}, len(groups))
		for _, group := range groups {
			if group == nil {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(group.Name))
			if name == "" {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			fallback = append(fallback, &ldapattr.GroupInfo{Name: name})
			seen[name] = struct{}{}
		}
		if len(fallback) > 0 {
			sort.Slice(fallback, func(i, j int) bool {
				return fallback[i].Name < fallback[j].Name
			})
			return fallback, cacheDur, ldapDur, nil
		}
	}

	if sams := d.idx.ListEligibleGroupSAMs(); len(sams) > 0 {
		filtered := make([]*ldapattr.GroupInfo, 0, len(sams))
		for _, sam := range sams {
			if sam == "" {
				continue
			}
			filtered = append(filtered, &ldapattr.GroupInfo{Name: sam})
		}
		if len(filtered) > 0 {
			return filtered, cacheDur, ldapDur, nil
		}
	}

	return nil, cacheDur, ldapDur, nil
}

func (d *Domain) ensureListUsersIndexFresh() (time.Duration, time.Duration, error) {
	cacheStart := time.Now()
	refreshedAt := d.idx.GetListUsersRefreshedAt()
	if !refreshedAt.IsZero() && time.Since(refreshedAt) < ldapcache.CurrentPolicy().TTL {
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
	d.idx.SetListUsersRefreshedAt(fullAt)
	return time.Since(cacheStart), time.Since(ldapStart), nil
}

func (d *Domain) ensureListGroupsIndexFresh() (time.Duration, time.Duration, error) {
	cacheStart := time.Now()
	refreshedAt := d.idx.GetListGroupsRefreshedAt()
	if !refreshedAt.IsZero() && time.Since(refreshedAt) < ldapcache.CurrentPolicy().TTL {
		return time.Since(cacheStart), 0, nil
	}

	d.listGroupsWarmMu.Lock()
	defer d.listGroupsWarmMu.Unlock()

	refreshedAt = d.idx.GetListGroupsRefreshedAt()
	if !refreshedAt.IsZero() && time.Since(refreshedAt) < ldapcache.CurrentPolicy().TTL {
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

	d.listGroupsWarmed = true
	fullAt, err := d.lastFullRefreshAt(candidate.fqdn)
	if err != nil {
		return time.Since(cacheStart), time.Since(ldapStart), err
	}
	d.idx.SetListGroupsRefreshedAt(fullAt)
	return time.Since(cacheStart), time.Since(ldapStart), nil
}

func (d *Domain) listEligibleGroupsFromLDAP(client *ldapclient.ADClient) ([]*ldapattr.GroupInfo, error) {
	req := &ldap.SearchRequest{
		BaseDN:       d.baseDN,
		Scope:        ldap.ScopeWholeSubtree,
		DerefAliases: ldap.NeverDerefAliases,
		SizeLimit:    0,
		TimeLimit:    20,
		TypesOnly:    false,
		Filter:       "(objectClass=group)",
		Attributes:   []string{"sAMAccountName", "gidNumber", "groupType", "member", "objectSid", "objectClass", "whenChanged", "uSNChanged", "uSNCreated"},
	}

	entries, err := client.SearchWithPaging(req)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, nil
	}

	groups := make([]*ldapattr.GroupInfo, 0, len(entries))
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		attrs := entryAttrsToLowerMap(entry)
		rec := ldapcache.ObjectRecord{DN: entry.DN, Attributes: attrs}
		if !isEligibleListGroupRecord(rec) {
			if sam := firstNonEmpty(attrs["samaccountname"]); sam != "" {
				d.idx.clearListGroupSAM(sam)
			}
			continue
		}

		ldapcache.SaveEntry(d.dnsDomain, entry)
		d.idx.MaybeIndexRecord(rec)

		group, err := ldapattr.EntryToGroupInfo(entry)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(group.Name) == "" {
			continue
		}
		groups = append(groups, &ldapattr.GroupInfo{Name: strings.ToLower(strings.TrimSpace(group.Name)), DN: strings.TrimSpace(group.DN)})
	}

	sort.Slice(groups, func(i, j int) bool {
		return groups[i].Name < groups[j].Name
	})
	return groups, nil
}

func (d *Domain) GetUserByUID(uid uint32) (*ldapattr.UserInfo, error) {
	user, _, err := d.GetUserByUIDTimed(uid)
	return user, err
}

func (d *Domain) GetGroupByGID(gid uint32) (*ldapattr.GroupInfo, error) {
	group, _, err := d.GetGroupByGIDTimed(gid)
	return group, err
}

func (d *Domain) GetUserGroups(username string) ([]uint32, error) {
	gids, _, err := d.GetUserGroupsTimed(username)
	return gids, err
}

func isSecurityEnabledGroupType(groupTypeRaw string) bool {
	return ldapattr.IsSecurityEnabledGroupType(groupTypeRaw)
}

func (d *Domain) GetUserBySID(sid string) (*ldapattr.UserInfo, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return nil, err
	}
	if user, found, err := d.cachedUser("objectSid", canonical); found || err != nil {
		return user, err
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	user, err := client.GetUserBySID(canonical)
	if err != nil {
		return nil, err
	}
	if user != nil && user.DN != "" {
		d.idx.set(idxUserSAMPrefix, user.Username, user.DN)
		d.idx.setUserSID(user.SID, user.DN)
		d.watchDN(user.DN)
	}
	return user, nil
}

func (d *Domain) GetUserSIDsBySID(sid string) ([]string, error) {
	targetSID := strings.TrimSpace(sid)
	if targetSID == "" {
		return nil, fmt.Errorf("user SID is required")
	}

	sids, err := withLDAPFailover(d, "user SID expansion for "+targetSID, targetSID, func(client *ldapclient.ADClient) ([]string, error) {
		return client.GetUserSIDsBySID(targetSID)
	})
	if err != nil {
		return nil, err
	}
	return sids, nil
}

func (d *Domain) GetUserAliasSIDsBySID(sid string) ([]string, error) {
	targetSID := strings.TrimSpace(sid)
	if targetSID == "" {
		return nil, fmt.Errorf("user SID is required")
	}

	sids, err := withLDAPFailover(d, "user alias SID expansion for "+targetSID, targetSID, func(client *ldapclient.ADClient) ([]string, error) {
		return client.GetUserAliasSIDsBySID(targetSID)
	})
	if err != nil {
		return nil, err
	}
	return sids, nil
}

func (d *Domain) GetComputerSID(hostname string) (string, error) {
	host := strings.TrimSpace(hostname)
	hostUpper := strings.ToUpper(host)
	hostUpperNoDollar := strings.TrimSuffix(hostUpper, "$")

	if hostUpperNoDollar != "" {
		var cachedSID string
		_ = d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
			if cachedSID != "" {
				return nil
			}
			if !containsFold(rec.Attributes["objectclass"], "computer") {
				return nil
			}

			sam := strings.ToUpper(strings.TrimSpace(firstNonEmpty(rec.Attributes["samaccountname"])))
			dnsHost := strings.ToUpper(strings.TrimSpace(firstNonEmpty(rec.Attributes["dnshostname"])))
			if sam == "" && dnsHost == "" {
				return nil
			}

			samNoDollar := strings.TrimSuffix(sam, "$")
			if sam != hostUpperNoDollar+"$" && samNoDollar != hostUpperNoDollar && dnsHost != hostUpper {
				return nil
			}

			sid := strings.TrimSpace(recordSIDString(rec))
			if sid == "" {
				return nil
			}
			cachedSID = sid
			d.watchDN(rec.DN)
			return nil
		})
		if cachedSID != "" {
			return cachedSID, nil
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GetComputerSID(hostname)
}

func (d *Domain) LookupSID(sid string) (name string, accountType int, err error) {
	targetSID := strings.TrimSpace(sid)
	if targetSID != "" {
		if dn := d.idx.GetUserDNBySID(targetSID); dn != "" {
			d.watchDN(dn)
			rec, found, recErr := ldapcache.LoadObjectRecordByDN(dn)
			if recErr == nil && found {
				recSID := recordSIDString(rec)
				if recSID != "" && strings.EqualFold(recSID, targetSID) {
					cachedName := strings.TrimSpace(firstNonEmpty(rec.Attributes["samaccountname"]))
					if cachedName != "" {
						d.idx.set(idxUserSAMPrefix, cachedName, rec.DN)
						return cachedName, 1, nil
					}
				}
			}
		}

		if dn := d.idx.GetGroupDNBySID(targetSID); dn != "" {
			d.watchDN(dn)
			rec, found, recErr := ldapcache.LoadObjectRecordByDN(dn)
			if recErr == nil && found {
				recSID := recordSIDString(rec)
				if recSID != "" && strings.EqualFold(recSID, targetSID) {
					cachedName := strings.TrimSpace(firstNonEmpty(rec.Attributes["samaccountname"]))
					if cachedName != "" {
						d.idx.set(idxGroupSAMPrefix, cachedName, rec.DN)
						return cachedName, 2, nil
					}
				}
			}
		}

		cachedName := ""
		cachedType := 0
		_ = d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
			if cachedName != "" {
				return nil
			}
			recSID := recordSIDString(rec)
			if recSID == "" || !strings.EqualFold(recSID, targetSID) {
				return nil
			}

			attrs := rec.Attributes
			if attrs == nil {
				return nil
			}
			cachedName = strings.TrimSpace(firstNonEmpty(attrs["samaccountname"]))
			if cachedName == "" {
				return nil
			}

			isUser := containsFold(attrs["objectclass"], "user")
			isGroup := containsFold(attrs["objectclass"], "group")
			if isUser {
				cachedType = 1
				d.idx.set(idxUserSAMPrefix, cachedName, rec.DN)
				d.idx.setUserSID(recSID, rec.DN)
				d.watchDN(rec.DN)
			} else if isGroup {
				cachedType = 2
				d.idx.set(idxGroupSAMPrefix, cachedName, rec.DN)
				d.idx.setGroupSID(recSID, rec.DN)
				d.watchDN(rec.DN)
			}
			return nil
		})
		if cachedName != "" {
			return cachedName, cachedType, nil
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.LookupSID(sid)
}

func (d *Domain) LookupName(name string) (sid string, accountType int, err error) {
	targetName := strings.TrimSpace(name)
	if targetName != "" {
		if dn := d.idx.GetUserDNBySAM(targetName); dn != "" {
			d.watchDN(dn)
			rec, found, recErr := ldapcache.LoadObjectRecordByDN(dn)
			if recErr == nil && found {
				if sid := strings.TrimSpace(recordSIDString(rec)); sid != "" {
					return sid, 1, nil
				}
			}
		}

		if dn := d.idx.GetGroupDNBySAM(targetName); dn != "" {
			d.watchDN(dn)
			rec, found, recErr := ldapcache.LoadObjectRecordByDN(dn)
			if recErr == nil && found {
				if sid := strings.TrimSpace(recordSIDString(rec)); sid != "" {
					return sid, 2, nil
				}
			}
		}
	}

	if targetName != "" {
		cachedSID := ""
		cachedType := 0
		_ = d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
			if cachedSID != "" {
				return nil
			}
			attrs := rec.Attributes
			if attrs == nil {
				return nil
			}
			sam := strings.TrimSpace(firstNonEmpty(attrs["samaccountname"]))
			if sam == "" || !strings.EqualFold(sam, targetName) {
				return nil
			}

			recSID := recordSIDString(rec)
			if recSID == "" {
				return nil
			}
			cachedSID = recSID

			isUser := containsFold(attrs["objectclass"], "user")
			isGroup := containsFold(attrs["objectclass"], "group")
			if isUser {
				cachedType = 1
				d.idx.set(idxUserSAMPrefix, sam, rec.DN)
				d.watchDN(rec.DN)
			} else if isGroup {
				cachedType = 2
				d.idx.set(idxGroupSAMPrefix, sam, rec.DN)
				d.watchDN(rec.DN)
			}
			return nil
		})
		if cachedSID != "" {
			return cachedSID, cachedType, nil
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.LookupName(name)
}

func recordSIDString(rec ldapcache.ObjectRecord) string {
	if rec.Attributes == nil {
		return ""
	}
	raw := strings.TrimSpace(firstNonEmpty(rec.Attributes["objectsid"]))
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToUpper(raw), "S-") {
		return raw
	}
	// Cached records are JSON-encoded. Binary objectSid bytes can be mangled when
	// persisted as strings, so only trust canonical textual SIDs from cache.
	return ""
}

func (d *Domain) SIDToUID(sid string) (uint32, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return 0, err
	}
	entry, found, err := d.cachedMappedEntry("user", "objectSid", canonical)
	if err != nil {
		return 0, err
	}
	if found {
		return ldapattr.POSIXID(entry, "uidNumber")
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.SIDToUID(canonical)
}

func (d *Domain) SIDToGID(sid string) (uint32, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return 0, err
	}
	entry, found, err := d.cachedMappedEntry("group", "objectSid", canonical)
	if err != nil {
		return 0, err
	}
	if found {
		return ldapattr.POSIXID(entry, "gidNumber")
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.SIDToGID(canonical)
}

func (d *Domain) UIDToSID(uid uint32) (string, error) {
	if err := ldapattr.ValidatePOSIXID(uid, "uidNumber"); err != nil {
		return "", err
	}
	entry, found, err := d.cachedMappedEntry("user", "uidNumber", strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", err
	}
	if found {
		return ldapattr.EntrySID(entry)
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.UIDToSID(uid)
}

func (d *Domain) GIDToSID(gid uint32) (string, error) {
	if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
		return "", err
	}
	entry, found, err := d.cachedMappedEntry("group", "gidNumber", strconv.FormatUint(uint64(gid), 10))
	if err != nil {
		return "", err
	}
	if found {
		return ldapattr.EntrySID(entry)
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GIDToSID(gid)
}
