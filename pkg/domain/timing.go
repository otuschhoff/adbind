package domain

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

// CallDurations tracks where request time was spent.
type CallDurations struct {
	Cache time.Duration
	LDAP  time.Duration
}

func (d *Domain) ListUsersTimed() ([]*ldapattr.UserInfo, CallDurations, error) {
	users, cacheDur, ldapDur, err := d.listUsersWithDurations()
	return users, CallDurations{Cache: cacheDur, LDAP: ldapDur}, err
}

func (d *Domain) ListGroupsTimed() ([]*ldapattr.GroupInfo, CallDurations, error) {
	groups, cacheDur, ldapDur, err := d.listGroupsWithDurations()
	return groups, CallDurations{Cache: cacheDur, LDAP: ldapDur}, err
}

func (d *Domain) GetGroupTimed(name string) (*ldapattr.GroupInfo, CallDurations, error) {
	var dur CallDurations

	name = strings.TrimSpace(name)
	if name == "" {
		return nil, dur, fmt.Errorf("group name is required")
	}

	cacheStart := time.Now()
	if gid := d.idx.GetGroupGIDBySAM(name); gid != 0 {
		if summary, ok := d.idx.GetGroupSummaryByGID(gid); ok {
			if summary.DN != "" {
				d.watchDN(summary.DN)
			}
			members := summary.Members
			if len(members) == 0 && summary.MemberCount > 0 {
				members = make([]string, summary.MemberCount)
			}
			dur.Cache += time.Since(cacheStart)
			return &ldapattr.GroupInfo{Name: summary.SAM, GID: gid, Members: members, DN: summary.DN}, dur, nil
		}
	}

	if dn := d.idx.GetGroupDNBySAM(name); dn != "" {
		d.watchDN(dn)
		rec, found, err := ldapcache.LoadObjectRecordByDN(dn)
		if err == nil && found {
			if grp := recordToGroup(rec); grp != nil && grp.Name != "" {
				d.idx.setGroupSAMGID(grp.Name, grp.GID)
				d.idx.setGroupSummaryByGID(grp.GID, grp.Name, grp.Members, rec.DN)
				dur.Cache += time.Since(cacheStart)
				return grp, dur, nil
			}
		}
	}
	dur.Cache += time.Since(cacheStart)

	grp, ldapDur, err := withLDAPFailoverTimed(d, "group lookup for "+name, name, func(client *ldapclient.ADClient) (*ldapattr.GroupInfo, error) {
		return client.GetGroupByName(name)
	})
	dur.LDAP += ldapDur
	if err != nil {
		return nil, dur, err
	}
	if grp != nil && grp.DN != "" {
		d.idx.set(idxGroupSAMPrefix, grp.Name, grp.DN)
		d.idx.setGroupSAMGID(grp.Name, grp.GID)
		d.idx.setGroupSummaryByGID(grp.GID, grp.Name, grp.Members, grp.DN)
		d.watchDN(grp.DN)
	}
	return grp, dur, nil
}

func (d *Domain) GetUserTimed(username string) (*ldapattr.UserInfo, CallDurations, error) {
	var dur CallDurations

	username = strings.TrimSpace(username)
	if username == "" {
		return nil, dur, fmt.Errorf("username is required")
	}

	cacheStart := time.Now()
	if dn := d.idx.GetUserDNBySAM(username); dn != "" {
		d.watchDN(dn)
		rec, found, err := ldapcache.LoadObjectRecordByDN(dn)
		if err == nil && found {
			if user := recordToUser(rec, d.cfg.HomeDirBasePath); user != nil && user.Username != "" {
				dur.Cache += time.Since(cacheStart)
				return user, dur, nil
			}
		}
	}
	dur.Cache += time.Since(cacheStart)

	user, ldapDur, err := withLDAPFailoverTimed(d, "user lookup for "+username, username, func(client *ldapclient.ADClient) (*ldapattr.UserInfo, error) {
		return client.GetUserByName(username)
	})
	dur.LDAP += ldapDur
	if err != nil {
		return nil, dur, err
	}
	if user != nil && user.DN != "" {
		d.idx.set(idxUserSAMPrefix, user.Username, user.DN)
		d.watchDN(user.DN)
	}
	return user, dur, nil
}

func (d *Domain) GetUserByUIDTimed(uid uint32) (*ldapattr.UserInfo, CallDurations, error) {
	var dur CallDurations

	cacheStart := time.Now()
	if uid != 0 {
		if dn := d.idx.GetUserDNByUID(uid); dn != "" {
			d.watchDN(dn)
			rec, found, err := ldapcache.LoadObjectRecordByDN(dn)
			if err == nil && found {
				if user := recordToUser(rec, d.cfg.HomeDirBasePath); user != nil && user.UID == uid {
					d.idx.set(idxUserSAMPrefix, user.Username, rec.DN)
					d.idx.setUserUID(user.UID, rec.DN)
					dur.Cache += time.Since(cacheStart)
					return user, dur, nil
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
			dur.Cache += time.Since(cacheStart)
			return cachedUser, dur, nil
		}
	}
	dur.Cache += time.Since(cacheStart)

	user, ldapDur, err := withLDAPFailoverTimed(d, fmt.Sprintf("user lookup for uid %d", uid), fmt.Sprintf("%d", uid), func(client *ldapclient.ADClient) (*ldapattr.UserInfo, error) {
		return client.GetUserByUID(uid)
	})
	dur.LDAP += ldapDur
	if err != nil {
		return nil, dur, err
	}
	user = normalizeUserInfoCase(user)
	if user != nil && user.DN != "" {
		d.idx.set(idxUserSAMPrefix, user.Username, user.DN)
		d.idx.setUserUID(user.UID, user.DN)
		d.watchDN(user.DN)
	}
	return user, dur, nil
}

func (d *Domain) GetGroupByGIDTimed(gid uint32) (*ldapattr.GroupInfo, CallDurations, error) {
	var dur CallDurations

	cacheStart := time.Now()
	if gid != 0 {
		if summary, ok := d.idx.GetGroupSummaryByGID(gid); ok {
			if summary.DN != "" {
				d.watchDN(summary.DN)
			}
			members := summary.Members
			if len(members) == 0 && summary.MemberCount > 0 {
				members = make([]string, summary.MemberCount)
			}
			dur.Cache += time.Since(cacheStart)
			return &ldapattr.GroupInfo{
				Name:    summary.SAM,
				GID:     gid,
				Members: members,
				DN:      summary.DN,
			}, dur, nil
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
					dur.Cache += time.Since(cacheStart)
					return group, dur, nil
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
			dur.Cache += time.Since(cacheStart)
			return cachedGroup, dur, nil
		}
	}
	dur.Cache += time.Since(cacheStart)

	grp, ldapDur, err := withLDAPFailoverTimed(d, fmt.Sprintf("group lookup for gid %d", gid), fmt.Sprintf("%d", gid), func(client *ldapclient.ADClient) (*ldapattr.GroupInfo, error) {
		return client.GetGroupByGID(gid)
	})
	dur.LDAP += ldapDur
	if err != nil {
		return nil, dur, err
	}
	grp = normalizeGroupInfoCase(grp)
	if grp != nil && grp.DN != "" {
		d.idx.set(idxGroupSAMPrefix, grp.Name, grp.DN)
		d.idx.setGroupSAMGID(grp.Name, grp.GID)
		d.idx.setGroupGID(grp.GID, grp.DN)
		d.idx.setGroupSummaryByGID(grp.GID, grp.Name, grp.Members, grp.DN)
		d.watchDN(grp.DN)
	}
	return grp, dur, nil
}

func (d *Domain) GetUserGroupsTimed(username string) ([]uint32, CallDurations, error) {
	var dur CallDurations

	cacheStart := time.Now()
	userSAM := strings.TrimSpace(username)
	if userSAM != "" {
		if gids := d.idx.GetUserGroupsBySAM(userSAM); gids != nil {
			dur.Cache += time.Since(cacheStart)
			return gids, dur, nil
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
				dur.Cache += time.Since(cacheStart)
				return []uint32{}, dur, nil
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

				groupTypeRaw := strings.TrimSpace(firstNonEmpty(rec.Attributes["grouptype"]))
				if !isSecurityEnabledGroupType(groupTypeRaw) {
					continue
				}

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
				dur.Cache += time.Since(cacheStart)
				return gids, dur, nil
			}
		}
	}
	dur.Cache += time.Since(cacheStart)

	gids, ldapDur, err := withLDAPFailoverTimed(d, "user group lookup for "+username, username, func(client *ldapclient.ADClient) ([]uint32, error) {
		return client.GetUserGroups(username)
	})
	dur.LDAP += ldapDur
	if err == nil && userSAM != "" {
		d.idx.setUserGroupsBySAM(userSAM, gids)
	}
	return gids, dur, err
}
