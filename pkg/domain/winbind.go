package domain

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
)

const listIndexTrustTTL = 24 * time.Hour

func (d *Domain) GetNetbiosName() (string, error) {
	d.domainMetaMu.RLock()
	if cached := strings.TrimSpace(d.cachedNetbiosName); cached != "" {
		d.domainMetaMu.RUnlock()
		return cached, nil
	}
	d.domainMetaMu.RUnlock()

	var cachedName string
	_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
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

	client := d.pickClient()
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
	_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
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

	client := d.pickClient()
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
	client := d.pickClient()
	if client == nil {
		return fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.AuthenticateUser(username, password)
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
	if err := ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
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

	client := d.pickClient()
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
	minimalReq := &ldap.SearchRequest{
		BaseDN:       d.baseDN,
		Scope:        ldap.ScopeWholeSubtree,
		DerefAliases: ldap.NeverDerefAliases,
		SizeLimit:    0,
		TimeLimit:    20,
		TypesOnly:    false,
		Filter:       "(&(objectClass=user)(objectCategory=person))",
		Attributes:   []string{"sAMAccountName", "uidNumber", "gidNumber", "objectSid", "objectClass", "objectCategory", "whenChanged", "uSNChanged", "uSNCreated"},
	}

	entries, err := client.SearchWithPaging(minimalReq)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, nil
	}

	fullAttrs := []string{"sAMAccountName", "uidNumber", "gidNumber", "displayName", "cn", "homeDirectory", "unixHomeDirectory", "loginShell", "objectSid", "objectClass", "objectCategory", "whenChanged", "uSNChanged", "uSNCreated"}
	type candidate struct {
		dn  string
		sam string
	}
	totalEntries := len(entries)
	minimalEligible := 0
	candidates := make([]candidate, 0, len(entries))
	seenCandidates := make(map[string]struct{}, len(entries))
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
		minimalEligible++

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
		key := sam + "\x00" + strings.ToLower(dn)
		if _, seen := seenCandidates[key]; !seen {
			candidates = append(candidates, candidate{dn: dn, sam: sam})
			seenCandidates[key] = struct{}{}
		}
		if _, seen := seenUsers[sam]; !seen {
			users = append(users, &ldapattr.UserInfo{Username: sam, DN: dn})
			seenUsers[sam] = struct{}{}
		}
	}

	hydratedEligible := 0
	hydratedFailed := 0
	for _, c := range candidates {
		hydrateReq := &ldap.SearchRequest{
			BaseDN:       c.dn,
			Scope:        ldap.ScopeBaseObject,
			DerefAliases: ldap.NeverDerefAliases,
			SizeLimit:    1,
			TimeLimit:    20,
			TypesOnly:    false,
			Filter:       "(objectClass=*)",
			Attributes:   fullAttrs,
		}

		hydratedEntries, hydrateErr := client.SearchWithPaging(hydrateReq)
		if hydrateErr != nil || len(hydratedEntries) == 0 || hydratedEntries[0] == nil {
			hydratedFailed++
			continue
		}
		hydratedEntry := hydratedEntries[0]
		hydratedAttrs := entryAttrsToLowerMap(hydratedEntry)
		hydratedRec := ldapcache.ObjectRecord{DN: hydratedEntry.DN, Attributes: hydratedAttrs}
		if !isEligibleListUserWithPOSIXRecord(hydratedRec) {
			hydratedFailed++
			continue
		}
		hydratedEligible++

		ldapcache.SaveEntry(d.dnsDomain, hydratedEntry)
		d.idx.MaybeIndexRecord(hydratedRec)
	}

	logging.Debugf("[DOMAIN] LIST_USERS LDAP phase stats total_entries=%d minimal_eligible=%d candidates=%d hydrated_eligible=%d hydrated_failed=%d returned=%d",
		totalEntries, minimalEligible, len(candidates), hydratedEligible, hydratedFailed, len(users))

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
			groups = append(groups, &ldapattr.GroupInfo{Name: sam})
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
	if err := ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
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

	client := d.pickClient()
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
	if !refreshedAt.IsZero() && time.Since(refreshedAt) < listIndexTrustTTL {
		return time.Since(cacheStart), 0, nil
	}

	candidates := d.orderedLDAPClients()
	if len(candidates) == 0 || candidates[0].client == nil {
		return time.Since(cacheStart), 0, nil
	}

	candidate := candidates[0]
	cachedUSN := d.maxCachedUSNForUsers()
	ldapStart := time.Now()
	if cachedUSN > 0 {
		if err := d.refreshListUsersByUSNDelta(candidate.fqdn, cachedUSN); err != nil {
			return time.Since(cacheStart), time.Since(ldapStart), err
		}
	} else {
		if _, err := d.listEligibleUsersFromLDAP(candidate.client); err != nil {
			return time.Since(cacheStart), time.Since(ldapStart), err
		}
	}

	d.idx.SetListUsersRefreshedAt(time.Now().UTC())
	return time.Since(cacheStart), time.Since(ldapStart), nil
}

func (d *Domain) ensureListGroupsIndexFresh() (time.Duration, time.Duration, error) {
	cacheStart := time.Now()
	refreshedAt := d.idx.GetListGroupsRefreshedAt()
	if !refreshedAt.IsZero() && time.Since(refreshedAt) < listIndexTrustTTL {
		return time.Since(cacheStart), 0, nil
	}

	d.listGroupsWarmMu.Lock()
	defer d.listGroupsWarmMu.Unlock()

	refreshedAt = d.idx.GetListGroupsRefreshedAt()
	if !refreshedAt.IsZero() && time.Since(refreshedAt) < listIndexTrustTTL {
		return time.Since(cacheStart), 0, nil
	}

	candidates := d.orderedLDAPClients()
	if len(candidates) == 0 || candidates[0].client == nil {
		return time.Since(cacheStart), 0, nil
	}

	candidate := candidates[0]
	cachedUSN := d.maxCachedUSNForGroups()
	ldapStart := time.Now()
	if cachedUSN > 0 {
		if err := d.refreshListGroupsByUSNDelta(candidate.fqdn, cachedUSN); err != nil {
			return time.Since(cacheStart), time.Since(ldapStart), err
		}
	} else {
		if _, err := d.listEligibleGroupsFromLDAP(candidate.client); err != nil {
			return time.Since(cacheStart), time.Since(ldapStart), err
		}
	}

	d.listGroupsWarmed = true
	d.idx.SetListGroupsRefreshedAt(time.Now().UTC())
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

		group := ldapattr.EntryToGroupInfo(entry)
		if group == nil || strings.TrimSpace(group.Name) == "" {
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
	if uid != 0 {
		if dn := d.idx.GetUserDNByUID(uid); dn != "" {
			d.watchDN(dn)
			rec, found, err := ldapcache.LoadObjectRecordByDN(dn)
			if err == nil && found {
				if user := recordToUser(rec, d.cfg.HomeDirBasePath); user != nil && user.UID == uid {
					d.idx.set(idxUserSAMPrefix, user.Username, rec.DN)
					d.idx.setUserUID(user.UID, rec.DN)
					return user, nil
				}
			}
		}

		var cachedUser *ldapattr.UserInfo
		_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
			if cachedUser != nil {
				return nil
			}
			if !containsFold(rec.Attributes["objectclass"], "user") {
				return nil
			}
			user := recordToUser(rec, d.cfg.HomeDirBasePath)
			if user == nil || user.UID == 0 {
				return nil
			}
			if user.UID == uid {
				cachedUser = user
				d.idx.set(idxUserSAMPrefix, user.Username, rec.DN)
				d.idx.setUserUID(user.UID, rec.DN)
				d.watchDN(rec.DN)
			}
			return nil
		})
		if cachedUser != nil {
			return cachedUser, nil
		}
	}

	user, err := withLDAPFailover(d, fmt.Sprintf("user lookup for uid %d", uid), fmt.Sprintf("%d", uid), func(client *ldapclient.ADClient) (*ldapattr.UserInfo, error) {
		return client.GetUserByUID(uid)
	})
	if err != nil {
		return nil, err
	}
	if user != nil && user.DN != "" {
		d.idx.set(idxUserSAMPrefix, user.Username, user.DN)
		d.idx.setUserUID(user.UID, user.DN)
		d.watchDN(user.DN)
	}
	return user, nil
}

func (d *Domain) GetGroupByGID(gid uint32) (*ldapattr.GroupInfo, error) {
	if gid != 0 {
		if summary, ok := d.idx.GetGroupSummaryByGID(gid); ok {
			if summary.DN != "" {
				d.watchDN(summary.DN)
			}
			members := summary.Members
			if len(members) == 0 && summary.MemberCount > 0 {
				members = make([]string, summary.MemberCount)
			}
			return &ldapattr.GroupInfo{
				Name:    summary.SAM,
				GID:     gid,
				Members: members,
				DN:      summary.DN,
			}, nil
		}

		if dn := d.idx.GetGroupDNByGID(gid); dn != "" {
			d.watchDN(dn)
			rec, found, err := ldapcache.LoadObjectRecordByDN(dn)
			if err == nil && found {
				if group := recordToGroup(rec); group != nil && group.GID == gid {
					d.idx.set(idxGroupSAMPrefix, group.Name, rec.DN)
					d.idx.setGroupSAMGID(group.Name, group.GID)
					d.idx.setGroupGID(group.GID, rec.DN)
					d.idx.setGroupSummaryByGID(group.GID, group.Name, group.Members, rec.DN)
					return group, nil
				}
			}
		}

		var cachedGroup *ldapattr.GroupInfo
		_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
			if cachedGroup != nil {
				return nil
			}
			if !containsFold(rec.Attributes["objectclass"], "group") {
				return nil
			}
			group := recordToGroup(rec)
			if group == nil || group.GID == 0 {
				return nil
			}
			if group.GID == gid {
				cachedGroup = group
				d.idx.set(idxGroupSAMPrefix, group.Name, rec.DN)
				d.idx.setGroupSAMGID(group.Name, group.GID)
				d.idx.setGroupGID(group.GID, rec.DN)
				d.idx.setGroupSummaryByGID(group.GID, group.Name, group.Members, rec.DN)
				d.watchDN(rec.DN)
			}
			return nil
		})
		if cachedGroup != nil {
			return cachedGroup, nil
		}
	}

	grp, err := withLDAPFailover(d, fmt.Sprintf("group lookup for gid %d", gid), fmt.Sprintf("%d", gid), func(client *ldapclient.ADClient) (*ldapattr.GroupInfo, error) {
		return client.GetGroupByGID(gid)
	})
	if err != nil {
		return nil, err
	}
	if grp != nil && grp.DN != "" {
		d.idx.set(idxGroupSAMPrefix, grp.Name, grp.DN)
		d.idx.setGroupSAMGID(grp.Name, grp.GID)
		d.idx.setGroupGID(grp.GID, grp.DN)
		d.idx.setGroupSummaryByGID(grp.GID, grp.Name, grp.Members, grp.DN)
		d.watchDN(grp.DN)
	}
	return grp, nil
}

func (d *Domain) GetUserGroups(username string) ([]uint32, error) {
	userSAM := strings.TrimSpace(username)
	if userSAM != "" {
		if gids := d.idx.GetUserGroupsBySAM(userSAM); gids != nil {
			return gids, nil
		}
	}

	if userSAM != "" {
		var memberOf []string
		_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
			if len(memberOf) > 0 {
				return nil
			}
			if !containsFold(rec.Attributes["objectclass"], "user") {
				return nil
			}
			sam := strings.TrimSpace(firstNonEmpty(rec.Attributes["samaccountname"]))
			if sam == "" || !strings.EqualFold(sam, userSAM) {
				return nil
			}
			memberOf = append([]string(nil), rec.Attributes["memberof"]...)
			d.idx.set(idxUserSAMPrefix, sam, rec.DN)
			d.watchDN(rec.DN)
			return nil
		})

		if memberOf != nil {
			if len(memberOf) == 0 {
				return []uint32{}, nil
			}

			gids := make([]uint32, 0, len(memberOf))
			seenGIDs := make(map[uint32]struct{}, len(memberOf))
			missingGroup := false
			for _, groupDN := range memberOf {
				groupDN = strings.TrimSpace(groupDN)
				if groupDN == "" {
					continue
				}

				rec, found, err := ldapcache.LoadObjectRecordByDN(groupDN)
				if err != nil || !found {
					missingGroup = true
					continue
				}

				// Exclude distribution groups: include only security-enabled groups.
				groupTypeRaw := strings.TrimSpace(firstNonEmpty(rec.Attributes["grouptype"]))
				if !isSecurityEnabledGroupType(groupTypeRaw) {
					continue
				}

				// WINBINDD_GETGROUPS should include only explicit POSIX groups.
				gidRaw := strings.TrimSpace(firstNonEmpty(rec.Attributes["gidnumber"]))
				if gidRaw == "" {
					continue
				}
				gidParsed, parseErr := strconv.ParseUint(gidRaw, 10, 32)
				if parseErr != nil || gidParsed == 0 {
					continue
				}
				gid := uint32(gidParsed)
				if _, exists := seenGIDs[gid]; exists {
					continue
				}
				seenGIDs[gid] = struct{}{}

				grp := recordToGroup(rec)
				if grp == nil {
					continue
				}
				gids = append(gids, gid)
				if strings.TrimSpace(grp.Name) != "" {
					d.idx.set(idxGroupSAMPrefix, grp.Name, rec.DN)
				}
				d.watchDN(rec.DN)
			}

			if !missingGroup {
				d.idx.setUserGroupsBySAM(userSAM, gids)
				return gids, nil
			}
		}
	}

	gids, err := withLDAPFailover(d, "user group lookup for "+username, username, func(client *ldapclient.ADClient) ([]uint32, error) {
		return client.GetUserGroups(username)
	})
	if err == nil && userSAM != "" {
		d.idx.setUserGroupsBySAM(userSAM, gids)
	}
	return gids, err
}

func isSecurityEnabledGroupType(groupTypeRaw string) bool {
	groupTypeRaw = strings.TrimSpace(groupTypeRaw)
	if groupTypeRaw == "" {
		return false
	}
	var groupType uint32
	if strings.HasPrefix(groupTypeRaw, "-") {
		v, err := strconv.ParseInt(groupTypeRaw, 10, 32)
		if err != nil {
			return false
		}
		groupType = uint32(int32(v))
	} else {
		v, err := strconv.ParseUint(groupTypeRaw, 10, 32)
		if err != nil {
			return false
		}
		groupType = uint32(v)
	}
	return (groupType & 0x80000000) != 0
}

func (d *Domain) GetUserBySID(sid string) (*ldapattr.UserInfo, error) {
	targetSID := strings.TrimSpace(sid)
	if targetSID != "" {
		if dn := d.idx.GetUserDNBySID(targetSID); dn != "" {
			d.watchDN(dn)
			rec, found, recErr := ldapcache.LoadObjectRecordByDN(dn)
			if recErr == nil && found {
				recSID := recordSIDString(rec)
				if recSID != "" && strings.EqualFold(recSID, targetSID) {
					if user := recordToUser(rec, d.cfg.HomeDirBasePath); user != nil && strings.TrimSpace(user.Username) != "" {
						d.idx.set(idxUserSAMPrefix, user.Username, rec.DN)
						return user, nil
					}
				}
			}
		}

		var cachedUser *ldapattr.UserInfo
		_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
			if cachedUser != nil {
				return nil
			}
			if !containsFold(rec.Attributes["objectclass"], "user") {
				return nil
			}
			recSID := recordSIDString(rec)
			if !strings.EqualFold(recSID, targetSID) {
				return nil
			}
			user := recordToUser(rec, d.cfg.HomeDirBasePath)
			if user == nil || strings.TrimSpace(user.Username) == "" {
				return nil
			}
			cachedUser = user
			d.idx.set(idxUserSAMPrefix, user.Username, rec.DN)
			d.idx.setUserSID(recSID, rec.DN)
			d.watchDN(rec.DN)
			return nil
		})
		if cachedUser != nil {
			return cachedUser, nil
		}
	}

	client := d.pickClient()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	user, err := client.GetUserBySID(sid)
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
		_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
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

	client := d.pickClient()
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
		_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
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

	client := d.pickClient()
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
		_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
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

	client := d.pickClient()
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
	targetSID := strings.TrimSpace(sid)
	if targetSID != "" {
		if dn := d.idx.GetUserDNBySID(targetSID); dn != "" {
			d.watchDN(dn)
			rec, found, recErr := ldapcache.LoadObjectRecordByDN(dn)
			if recErr == nil && found {
				recSID := recordSIDString(rec)
				if recSID != "" && strings.EqualFold(recSID, targetSID) {
					if user := recordToUser(rec, d.cfg.HomeDirBasePath); user != nil && user.UID != 0 {
						d.idx.set(idxUserSAMPrefix, user.Username, rec.DN)
						return user.UID, nil
					}
				}
			}
		}

		var cachedUID uint32
		_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
			if !containsFold(rec.Attributes["objectclass"], "user") {
				return nil
			}
			user := recordToUser(rec, d.cfg.HomeDirBasePath)
			if user == nil || user.UID == 0 {
				return nil
			}
			if strings.EqualFold(strings.TrimSpace(user.SID), targetSID) {
				cachedUID = user.UID
				d.idx.set(idxUserSAMPrefix, user.Username, rec.DN)
				d.idx.setUserSID(user.SID, rec.DN)
				d.watchDN(rec.DN)
			}
			return nil
		})
		if cachedUID != 0 {
			return cachedUID, nil
		}
	}

	client := d.pickClient()
	if client == nil {
		return 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.SIDToUID(sid)
}

func (d *Domain) SIDToGID(sid string) (uint32, error) {
	targetSID := strings.TrimSpace(sid)
	if targetSID != "" {
		if dn := d.idx.GetGroupDNBySID(targetSID); dn != "" {
			d.watchDN(dn)
			rec, found, recErr := ldapcache.LoadObjectRecordByDN(dn)
			if recErr == nil && found {
				recSID := recordSIDString(rec)
				if recSID != "" && strings.EqualFold(recSID, targetSID) {
					if group := recordToGroup(rec); group != nil && group.GID != 0 {
						d.idx.set(idxGroupSAMPrefix, group.Name, rec.DN)
						return group.GID, nil
					}
				}
			}
		}

		var cachedGID uint32
		_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
			if !containsFold(rec.Attributes["objectclass"], "group") {
				return nil
			}
			group := recordToGroup(rec)
			if group == nil || group.GID == 0 {
				return nil
			}
			if strings.EqualFold(strings.TrimSpace(group.SID), targetSID) {
				cachedGID = group.GID
				d.idx.set(idxGroupSAMPrefix, group.Name, rec.DN)
				d.idx.setGroupSID(group.SID, rec.DN)
				d.watchDN(rec.DN)
			}
			return nil
		})
		if cachedGID != 0 {
			return cachedGID, nil
		}
	}

	client := d.pickClient()
	if client == nil {
		return 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.SIDToGID(sid)
}

func (d *Domain) UIDToSID(uid uint32) (string, error) {
	if uid != 0 {
		cachedSID := ""
		_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
			if !containsFold(rec.Attributes["objectclass"], "user") {
				return nil
			}
			user := recordToUser(rec, d.cfg.HomeDirBasePath)
			if user == nil || user.UID == 0 {
				return nil
			}
			if user.UID == uid && strings.TrimSpace(user.SID) != "" {
				cachedSID = user.SID
				d.idx.set(idxUserSAMPrefix, user.Username, rec.DN)
				d.watchDN(rec.DN)
			}
			return nil
		})
		if cachedSID != "" {
			return cachedSID, nil
		}
	}

	client := d.pickClient()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.UIDToSID(uid)
}

func (d *Domain) GIDToSID(gid uint32) (string, error) {
	if gid != 0 {
		cachedSID := ""
		_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
			if !containsFold(rec.Attributes["objectclass"], "group") {
				return nil
			}
			group := recordToGroup(rec)
			if group == nil || group.GID == 0 {
				return nil
			}
			if group.GID == gid && strings.TrimSpace(group.SID) != "" {
				cachedSID = group.SID
				d.idx.set(idxGroupSAMPrefix, group.Name, rec.DN)
				d.watchDN(rec.DN)
			}
			return nil
		})
		if cachedSID != "" {
			return cachedSID, nil
		}
	}

	client := d.pickClient()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GIDToSID(gid)
}
