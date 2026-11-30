package domain

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
)

// Hints are expendable accelerators, bounded independently of authoritative LDAP records.
const (
	maxIndexHints       = 16000
	maxIndexHintBytes   = 16 << 20
	maxIndexHintRecord  = 1 << 20
	indexHintOverhead   = 256
	maxIndexMetaEntries = 32
	maxIndexMetaBytes   = 32 << 10
)

func (i *index) set(prefix string, sam string, dn string) {
	if !i.admitHint([]string{sam, dn}) {
		return
	}
	sam = strings.ToLower(strings.TrimSpace(sam))
	dn = strings.TrimSpace(dn)
	if sam == "" || dn == "" {
		return
	}
	switch prefix {
	case idxUserSAMPrefix:
		i.mu.Lock()
		i.userSAM[sam] = dn
		i.mu.Unlock()
	case idxGroupSAMPrefix:
		i.mu.Lock()
		i.groupSAM[sam] = dn
		i.mu.Unlock()
	}
}

func (i *index) setUserSID(sid, dn string) {
	if !i.admitHint([]string{sid, dn}) {
		return
	}
	sid = normalizeSIDKey(sid)
	dn = strings.TrimSpace(dn)
	if sid == "" || dn == "" {
		return
	}

	i.mu.Lock()
	i.userSID[sid] = dn
	i.mu.Unlock()
}

func (i *index) setGroupSID(sid, dn string) {
	if !i.admitHint([]string{sid, dn}) {
		return
	}
	sid = normalizeSIDKey(sid)
	dn = strings.TrimSpace(dn)
	if sid == "" || dn == "" {
		return
	}

	i.mu.Lock()
	i.groupSID[sid] = dn
	i.mu.Unlock()
}

func (i *index) setGroupSAMGID(sam string, gid uint32) {
	if !i.admitHint(sam) {
		return
	}
	sam = strings.ToLower(strings.TrimSpace(sam))
	if sam == "" || gid == 0 {
		return
	}

	i.mu.Lock()
	i.groupSAMGID[sam] = gid
	i.mu.Unlock()
}

func (i *index) setUserUID(uid uint32, dn string) {
	if !i.admitHint(dn) {
		return
	}
	dn = strings.TrimSpace(dn)
	if uid == 0 || dn == "" {
		return
	}
	i.mu.Lock()
	i.userUID[uid] = dn
	i.mu.Unlock()
}

func (i *index) setGroupGID(gid uint32, dn string) {
	if !i.admitHint(dn) {
		return
	}
	dn = strings.TrimSpace(dn)
	if gid == 0 || dn == "" {
		return
	}
	i.mu.Lock()
	i.groupGID[gid] = dn
	i.mu.Unlock()
}

func (i *index) setGroupSummaryByGID(gid uint32, sam string, members []string, dn string) {
	if !i.admitHint([]any{gid, sam, members, dn}) {
		return
	}
	sam = strings.ToLower(strings.TrimSpace(sam))
	dn = strings.TrimSpace(dn)
	if gid == 0 || sam == "" {
		return
	}
	memberSAMs := i.normalizeMembersForSummary(members)
	memberCount := len(memberSAMs)

	s := groupGIDSummary{SAM: sam, GID: gid, Members: memberSAMs, MemberCount: memberCount, DN: dn}
	i.mu.Lock()
	i.groupGIDHot[gid] = s
	i.mu.Unlock()
}

func (i *index) setDNSAM(dn, sam string) {
	if !i.admitHint([]string{dn, sam}) {
		return
	}
	dn = strings.ToLower(strings.TrimSpace(dn))
	sam = strings.ToLower(strings.TrimSpace(sam))
	if dn == "" || sam == "" {
		return
	}

	i.mu.Lock()
	i.dnSAM[dn] = sam
	i.mu.Unlock()
}

func (i *index) setDNUID(dn string, uid uint32) {
	if !i.admitHint(dn) {
		return
	}
	dn = strings.ToLower(strings.TrimSpace(dn))
	if dn == "" || uid == 0 {
		return
	}

	i.mu.Lock()
	i.dnUID[dn] = uid
	i.mu.Unlock()
}

func (i *index) setDNGID(dn string, gid uint32) {
	if !i.admitHint(dn) {
		return
	}
	dn = strings.ToLower(strings.TrimSpace(dn))
	if dn == "" || gid == 0 {
		return
	}

	i.mu.Lock()
	i.dnGID[dn] = gid
	i.mu.Unlock()
}

func (i *index) setUserGroupsBySAM(sam string, gids []uint32) {
	if !i.admitHint([]any{sam, gids}) {
		return
	}
	sam = strings.ToLower(strings.TrimSpace(sam))
	if sam == "" {
		return
	}

	cloned := append([]uint32(nil), gids...)
	i.mu.Lock()
	i.userGroups[sam] = cloned
	i.mu.Unlock()
}

func (i *index) MaybeIndexRecord(rec ldapcache.ObjectRecord) {
	i.expireHints()
	if ldapcache.DomainForDN(rec.DN) != i.dnsDomain {
		return
	}
	attrs := rec.Attributes
	if attrs == nil {
		return
	}
	objClasses := attrs["objectclass"]
	sam := firstNonEmpty(attrs["samaccountname"])
	if sam == "" {
		return
	}
	i.setDNSAM(rec.DN, sam)
	if uid := recordPOSIXIDHint(i.logger, rec, "uidNumber"); uid != 0 {
		i.setDNUID(rec.DN, uid)
	}
	if gid := recordPOSIXIDHint(i.logger, rec, "gidNumber"); gid != 0 {
		i.setDNGID(rec.DN, gid)
	}

	canonicalSID := normalizeSIDKey(firstNonEmpty(attrs["objectsid"]))
	if containsFold(objClasses, "user") {
		i.indexUserRecord(rec, sam, canonicalSID)
	}
	if containsFold(objClasses, "group") {
		i.indexGroupRecord(rec, sam, canonicalSID)
	}
}

func (i *index) indexUserRecord(rec ldapcache.ObjectRecord, sam, sid string) {
	i.set(idxUserSAMPrefix, sam, rec.DN)
	i.setUserSID(sid, rec.DN)
	if uid := recordPOSIXIDHint(i.logger, rec, "uidNumber"); uid != 0 {
		i.setUserUID(uid, rec.DN)
	}
	if isEligibleListUserRecord(rec) {
		i.setListUserSAM(sam, rec.DN)
		return
	}
	i.clearListUserSAM(sam)
}

func (i *index) indexGroupRecord(rec ldapcache.ObjectRecord, sam, sid string) {
	i.set(idxGroupSAMPrefix, sam, rec.DN)
	i.setGroupSID(sid, rec.DN)
	if gid := recordPOSIXIDHint(i.logger, rec, "gidNumber"); gid != 0 {
		members := rec.Attributes["member"]
		switch {
		case len(rec.Attributes["memberuid"]) != 0:
			members = rec.Attributes["memberuid"]
		case len(rec.Attributes["mssfu30memberuid"]) != 0:
			members = rec.Attributes["mssfu30memberuid"]
		}
		i.setGroupSAMGID(sam, gid)
		i.setGroupGID(gid, rec.DN)
		i.setGroupSummaryByGID(gid, sam, members, rec.DN)
	}
	if isEligibleListGroupRecord(i.logger, rec) {
		i.setListGroupSAM(sam, rec.DN)
		return
	}
	i.clearListGroupSAM(sam)
}

func (i *index) normalizeMembersForSummary(members []string) []string {
	if len(members) == 0 {
		return nil
	}
	out := make([]string, 0, len(members))
	for _, raw := range members {
		member := strings.TrimSpace(raw)
		if member == "" {
			continue
		}
		if sam := i.resolveMemberSAMLower(member); sam != "" {
			out = append(out, sam)
		}
	}
	return out
}

func (i *index) resolveMemberSAMLower(member string) string {
	member = strings.TrimSpace(member)
	if member == "" {
		return ""
	}

	if !looksLikeLDAPDN(member) {
		if isLikelySAMAccountName(member) {
			return strings.ToLower(member)
		}
		return ""
	}

	if sam := i.GetSAMByDN(member); sam != "" {
		return strings.ToLower(sam)
	}

	if rec, found, err := i.cacheState.LoadObjectRecordByDN(member, i.metrics); err == nil && found {
		if vals := rec.Attributes["samaccountname"]; len(vals) > 0 {
			sam := strings.ToLower(strings.TrimSpace(vals[0]))
			if isLikelySAMAccountName(sam) {
				i.setDNSAM(member, sam)
				return sam
			}
		}
	}

	// Preserve unresolved DN tokens so later request-time normalization can
	// still resolve them via live/cache SAM lookups without CN/display fallbacks.
	return member
}

func isLikelySAMAccountName(value string) bool {
	v := strings.TrimSpace(value)
	if v == "" {
		return false
	}
	if strings.ContainsAny(v, " ,=\\") {
		return false
	}
	return true
}

func cloneGroupGIDSummary(in groupGIDSummary) groupGIDSummary {
	out := in
	if len(in.Members) > 0 {
		out.Members = append([]string(nil), in.Members...)
	}
	return out
}

func looksLikeLDAPDN(value string) bool {
	return strings.Contains(value, "=") && strings.Contains(value, ",")
}

func recordPOSIXIDHint(appLogger *logging.Logger, rec ldapcache.ObjectRecord, attribute string) uint32 {
	id, err := ldapattr.POSIXID(recordToEntry(rec), attribute)
	if err != nil {
		appLogger.Debugf("[DOMAIN] Excluding invalid numeric index hint: %v", err)
		return 0
	}
	return id
}

func (i *index) expireHints() {
	i.mu.Lock()
	defer i.mu.Unlock()
	count := len(i.userSAM) + len(i.groupSAM) + len(i.userSID) + len(i.groupSID) + len(i.groupSAMGID) + len(i.userUID) + len(i.groupGID) + len(i.groupGIDHot) + len(i.dnSAM) + len(i.dnUID) + len(i.dnGID) + len(i.userGroups) + len(i.listUserSAM) + len(i.listGroupSAM)
	if i.now().Sub(i.cacheAt) < i.cacheState.CurrentPolicy().TTL && count < maxIndexHints && i.hintBytes <= maxIndexHintBytes {
		return
	}
	i.resetHintsLocked()
}

func (i *index) resetHintsLocked() {
	i.cacheAt = i.now()
	i.hintBytes = 0
	i.userSAM = make(map[string]string)
	i.groupSAM = make(map[string]string)
	i.userSID = make(map[string]string)
	i.groupSID = make(map[string]string)
	i.groupSAMGID = make(map[string]uint32)
	i.userUID = make(map[uint32]string)
	i.groupGID = make(map[uint32]string)
	i.groupGIDHot = make(map[uint32]groupGIDSummary)
	i.dnSAM = make(map[string]string)
	i.dnUID = make(map[string]uint32)
	i.dnGID = make(map[string]uint32)
	i.userGroups = make(map[string][]uint32)
	i.listUserSAM = make(map[string]struct{})
	i.listGroupSAM = make(map[string]struct{})
}

func (i *index) admitHint(value any) bool {
	body, err := json.Marshal(value)
	if err != nil || len(body) > maxIndexHintRecord {
		return false
	}
	i.expireHints()
	i.mu.Lock()
	defer i.mu.Unlock()
	size := len(body)*2 + indexHintOverhead
	if i.hintBytes+size > maxIndexHintBytes {
		i.resetHintsLocked()
	}
	i.hintBytes += size
	return true
}

func (i *index) persistHint(store *persist.Store, key string, value any) error {
	if !strings.HasPrefix(key, idxListUsersMetaKey) && !strings.HasPrefix(key, idxListGroupsMetaKey) {
		return nil
	}
	err := store.SetJSONBounded(key, "domain:idx:", value, time.Now().Add(i.cacheState.CurrentPolicy().TTL), maxIndexMetaEntries, maxIndexMetaBytes)
	store.ReportFailure(persist.DomainIndex, persist.Write, err)
	if err != nil {
		return fmt.Errorf("persist index freshness hint: %w", err)
	}
	return nil
}
