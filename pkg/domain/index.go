package domain

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
)

const (
	idxUserSAMPrefix      = "domain:idx:user:sam:v1:"
	idxListUserSAMPrefix  = "domain:idx:listusers:sam:v1:"
	idxListGroupSAMPrefix = "domain:idx:listgroups:sam:v1:"
	idxGroupSAMPrefix     = "domain:idx:group:sam:v1:"
	idxUserSIDPrefix      = "domain:idx:user:sid:v1:"
	idxGroupSIDPrefix     = "domain:idx:group:sid:v1:"
	idxGroupSAMGIDPrefix  = "domain:idx:group:samgid:v1:"
	idxUserUIDPrefix      = "domain:idx:user:uid:v1:"
	idxGroupGIDPrefix     = "domain:idx:group:gid:v1:"
	idxGroupGIDHotPrefix  = "domain:idx:group:gid:hot:v1:"
	idxDNSAMPrefix        = "domain:idx:dn:sam:v1:"
	idxDNUIDPrefix        = "domain:idx:dn:uid:v1:"
	idxDNGIDPrefix        = "domain:idx:dn:gid:v1:"
	idxUserGroupsPrefix   = "domain:idx:user:groups:v1:"
	idxListUsersMetaKey   = "domain:idx:listusers:meta:v2:"
	idxListGroupsMetaKey  = "domain:idx:listgroups:meta:v2:"
)

type index struct {
	dnsDomain string
	store     *persist.Store
	cacheAt   time.Time
	hintBytes int
	now       func() time.Time

	mu           sync.RWMutex
	userSAM      map[string]string          // sam(lower) -> dn
	listUserSAM  map[string]struct{}        // sam(lower) -> eligible for LIST_USERS
	listGroupSAM map[string]struct{}        // sam(lower) -> eligible for LIST_GROUPS
	groupSAM     map[string]string          // sam(lower) -> dn
	userSID      map[string]string          // sid(lower) -> dn
	groupSID     map[string]string          // sid(lower) -> dn
	groupSAMGID  map[string]uint32          // sam(lower) -> gid
	userUID      map[uint32]string          // uid -> dn
	groupGID     map[uint32]string          // gid -> dn
	groupGIDHot  map[uint32]groupGIDSummary // gid -> hot summary
	dnSAM        map[string]string          // dn(lower) -> sam(lower)
	dnUID        map[string]uint32          // dn(lower) -> uid
	dnGID        map[string]uint32          // dn(lower) -> gid
	userGroups   map[string][]uint32        // sam(lower) -> gids
}

type groupGIDSummary struct {
	SAM         string
	Members     []string
	MemberCount int
	DN          string
}

type indexValue struct {
	DN string `json:"dn"`
}

type numericIndexValue struct {
	Value uint32 `json:"value"`
}

type uint32ListValue struct {
	Values []uint32 `json:"values"`
}

type groupGIDSummaryValue struct {
	SAM         string   `json:"sam"`
	Members     []string `json:"members,omitempty"`
	MemberCount uint32   `json:"member_count"`
	DN          string   `json:"dn,omitempty"`
}

type indexTimestampValue struct {
	Unix int64 `json:"unix"`
}

func newIndex(dnsDomain string, store *persist.Store) *index {
	return &index{
		dnsDomain:    dnsDomain,
		store:        store,
		cacheAt:      time.Now(),
		now:          time.Now,
		userSAM:      make(map[string]string),
		listUserSAM:  make(map[string]struct{}),
		listGroupSAM: make(map[string]struct{}),
		groupSAM:     make(map[string]string),
		userSID:      make(map[string]string),
		groupSID:     make(map[string]string),
		groupSAMGID:  make(map[string]uint32),
		userUID:      make(map[uint32]string),
		groupGID:     make(map[uint32]string),
		groupGIDHot:  make(map[uint32]groupGIDSummary),
		dnSAM:        make(map[string]string),
		dnUID:        make(map[string]uint32),
		dnGID:        make(map[string]uint32),
		userGroups:   make(map[string][]uint32),
	}
}

func (i *index) key(prefix, sam string) string {
	sam = strings.ToLower(strings.TrimSpace(sam))
	if sam == "" {
		return ""
	}
	return prefix + i.dnsDomain + ":" + sam
}

func normalizeSIDKey(sid string) string {
	sid = strings.TrimSpace(sid)
	if sid == "" {
		return ""
	}
	if !strings.HasPrefix(strings.ToUpper(sid), "S-") {
		return ""
	}
	return strings.ToLower(sid)
}

func (i *index) numericKey(prefix string, n uint32) string {
	if n == 0 {
		return ""
	}
	return prefix + i.dnsDomain + ":" + strconv.FormatUint(uint64(n), 10)
}

func (i *index) metaKey(prefix string) string {
	if strings.TrimSpace(i.dnsDomain) == "" {
		return ""
	}
	return prefix + i.dnsDomain
}

func (i *index) dnKey(prefix, dn string) string {
	dn = strings.ToLower(strings.TrimSpace(dn))
	if dn == "" {
		return ""
	}
	return prefix + i.dnsDomain + ":" + dn
}

func (i *index) GetUserDNBySAM(sam string) string {
	i.expireHints()
	if i.store != nil {
		return i.freshDN("samaccountname", sam, "user")
	}
	sam = strings.ToLower(strings.TrimSpace(sam))
	if sam == "" {
		return ""
	}
	i.mu.RLock()
	if dn := i.userSAM[sam]; dn != "" {
		i.mu.RUnlock()
		return dn
	}
	i.mu.RUnlock()

	if i.store == nil {
		return ""
	}
	var v indexValue
	found, _ := i.store.GetJSON(i.key(idxUserSAMPrefix, sam), &v)
	if !found {
		return ""
	}
	dn := strings.TrimSpace(v.DN)
	if dn == "" {
		return ""
	}
	i.mu.Lock()
	i.userSAM[sam] = dn
	i.mu.Unlock()
	return dn
}

func (i *index) GetGroupDNBySAM(sam string) string {
	i.expireHints()
	if i.store != nil {
		return i.freshDN("samaccountname", sam, "group")
	}
	sam = strings.ToLower(strings.TrimSpace(sam))
	if sam == "" {
		return ""
	}
	i.mu.RLock()
	if dn := i.groupSAM[sam]; dn != "" {
		i.mu.RUnlock()
		return dn
	}
	i.mu.RUnlock()

	if i.store == nil {
		return ""
	}
	var v indexValue
	found, _ := i.store.GetJSON(i.key(idxGroupSAMPrefix, sam), &v)
	if !found {
		return ""
	}
	dn := strings.TrimSpace(v.DN)
	if dn == "" {
		return ""
	}
	i.mu.Lock()
	i.groupSAM[sam] = dn
	i.mu.Unlock()
	return dn
}

func (i *index) GetUserDNBySID(sid string) string {
	i.expireHints()
	if i.store != nil {
		return i.freshDN("objectsid", sid, "user")
	}
	sid = normalizeSIDKey(sid)
	if sid == "" {
		return ""
	}

	i.mu.RLock()
	if dn := i.userSID[sid]; dn != "" {
		i.mu.RUnlock()
		return dn
	}
	i.mu.RUnlock()

	if i.store == nil {
		return ""
	}
	var v indexValue
	found, _ := i.store.GetJSON(i.key(idxUserSIDPrefix, sid), &v)
	if !found {
		return ""
	}
	dn := strings.TrimSpace(v.DN)
	if dn == "" {
		return ""
	}

	i.mu.Lock()
	i.userSID[sid] = dn
	i.mu.Unlock()
	return dn
}

func (i *index) GetGroupDNBySID(sid string) string {
	i.expireHints()
	if i.store != nil {
		return i.freshDN("objectsid", sid, "group")
	}
	sid = normalizeSIDKey(sid)
	if sid == "" {
		return ""
	}

	i.mu.RLock()
	if dn := i.groupSID[sid]; dn != "" {
		i.mu.RUnlock()
		return dn
	}
	i.mu.RUnlock()

	if i.store == nil {
		return ""
	}
	var v indexValue
	found, _ := i.store.GetJSON(i.key(idxGroupSIDPrefix, sid), &v)
	if !found {
		return ""
	}
	dn := strings.TrimSpace(v.DN)
	if dn == "" {
		return ""
	}

	i.mu.Lock()
	i.groupSID[sid] = dn
	i.mu.Unlock()
	return dn
}

func (i *index) GetGroupGIDBySAM(sam string) uint32 {
	i.expireHints()
	if i.store != nil {
		dn := ldapcache.FindDN(i.dnsDomain, "samaccountname", sam)
		record, found, _ := ldapcache.LoadObjectRecordByDN(dn)
		if found {
			return recordPOSIXIDHint(record, "gidNumber")
		}
		return 0
	}
	sam = strings.ToLower(strings.TrimSpace(sam))
	if sam == "" {
		return 0
	}
	i.mu.RLock()
	if gid := i.groupSAMGID[sam]; gid != 0 {
		i.mu.RUnlock()
		return gid
	}
	i.mu.RUnlock()

	if i.store == nil {
		return 0
	}

	var v numericIndexValue
	found, _ := i.store.GetJSON(i.key(idxGroupSAMGIDPrefix, sam), &v)
	if !found || v.Value == 0 {
		return 0
	}

	i.mu.Lock()
	i.groupSAMGID[sam] = v.Value
	i.mu.Unlock()
	return v.Value
}

func (i *index) GetUserDNByUID(uid uint32) string {
	i.expireHints()
	if i.store != nil {
		return i.freshDN("uidnumber", strconv.FormatUint(uint64(uid), 10), "user")
	}
	if uid == 0 {
		return ""
	}
	i.mu.RLock()
	if dn := i.userUID[uid]; dn != "" {
		i.mu.RUnlock()
		return dn
	}
	i.mu.RUnlock()

	if i.store == nil {
		return ""
	}
	var v indexValue
	found, _ := i.store.GetJSON(i.numericKey(idxUserUIDPrefix, uid), &v)
	if !found {
		return ""
	}
	dn := strings.TrimSpace(v.DN)
	if dn == "" {
		return ""
	}
	i.mu.Lock()
	i.userUID[uid] = dn
	i.mu.Unlock()
	return dn
}

func (i *index) GetGroupDNByGID(gid uint32) string {
	i.expireHints()
	if i.store != nil {
		return i.freshDN("gidnumber", strconv.FormatUint(uint64(gid), 10), "group")
	}
	if gid == 0 {
		return ""
	}
	i.mu.RLock()
	if dn := i.groupGID[gid]; dn != "" {
		i.mu.RUnlock()
		return dn
	}
	i.mu.RUnlock()

	if i.store == nil {
		return ""
	}
	var v indexValue
	found, _ := i.store.GetJSON(i.numericKey(idxGroupGIDPrefix, gid), &v)
	if !found {
		return ""
	}
	dn := strings.TrimSpace(v.DN)
	if dn == "" {
		return ""
	}
	i.mu.Lock()
	i.groupGID[gid] = dn
	i.mu.Unlock()
	return dn
}

func (i *index) GetGroupSummaryByGID(gid uint32) (groupGIDSummary, bool) {
	i.expireHints()
	if i.store != nil {
		dn := ldapcache.FindDN(i.dnsDomain, "gidnumber", strconv.FormatUint(uint64(gid), 10))
		record, found, _ := ldapcache.LoadObjectRecordByDN(dn)
		if !found || !containsFold(record.Attributes["objectclass"], "group") {
			return groupGIDSummary{}, false
		}
		group := recordToGroup(record)
		if group == nil {
			return groupGIDSummary{}, false
		}
		members := i.normalizeMembersForSummary(group.Members)
		return groupGIDSummary{group.Name, members, len(members), record.DN}, true
	}
	if gid == 0 {
		return groupGIDSummary{}, false
	}

	i.mu.RLock()
	if s, ok := i.groupGIDHot[gid]; ok {
		i.mu.RUnlock()
		return cloneGroupGIDSummary(s), true
	}
	i.mu.RUnlock()

	if i.store == nil {
		return groupGIDSummary{}, false
	}

	var v groupGIDSummaryValue
	found, _ := i.store.GetJSON(i.numericKey(idxGroupGIDHotPrefix, gid), &v)
	if !found {
		return groupGIDSummary{}, false
	}

	sam := strings.ToLower(strings.TrimSpace(v.SAM))
	if sam == "" {
		return groupGIDSummary{}, false
	}

	s := groupGIDSummary{SAM: sam, Members: i.normalizeMembersForSummary(v.Members), MemberCount: int(v.MemberCount), DN: strings.TrimSpace(v.DN)}
	if len(s.Members) > 0 {
		s.MemberCount = len(s.Members)
	}
	i.mu.Lock()
	i.groupGIDHot[gid] = s
	i.mu.Unlock()
	return cloneGroupGIDSummary(s), true
}

func (i *index) ListGroupSummaries() []groupGIDSummary {
	i.expireHints()
	if i.store != nil {
		var summaries []groupGIDSummary
		_ = ldapcache.IterateObjectRecords(func(record ldapcache.ObjectRecord) error {
			if ldapcache.DomainForDN(record.DN) != i.dnsDomain || !containsFold(record.Attributes["objectclass"], "group") {
				return nil
			}
			group := recordToGroup(record)
			if group == nil {
				return nil
			}
			members := i.normalizeMembersForSummary(group.Members)
			summaries = append(summaries, groupGIDSummary{group.Name, members, len(members), record.DN})
			return nil
		})
		sort.Slice(summaries, func(left, right int) bool { return summaries[left].SAM < summaries[right].SAM })
		return summaries
	}
	i.mu.RLock()
	if len(i.groupGIDHot) > 0 {
		summaries := make([]groupGIDSummary, 0, len(i.groupGIDHot))
		for _, summary := range i.groupGIDHot {
			if summary.SAM == "" {
				continue
			}
			summaries = append(summaries, cloneGroupGIDSummary(summary))
		}
		i.mu.RUnlock()
		sort.Slice(summaries, func(a, b int) bool {
			return summaries[a].SAM < summaries[b].SAM
		})
		return summaries
	}
	i.mu.RUnlock()

	if i.store == nil {
		return nil
	}

	prefix := idxGroupGIDHotPrefix + i.dnsDomain + ":"
	summaries := make([]groupGIDSummary, 0)
	_ = i.store.IterateJSONPrefix(prefix, func() any { return &groupGIDSummaryValue{} }, func(_ string, value any) error {
		stored, ok := value.(*groupGIDSummaryValue)
		if !ok || stored == nil {
			return nil
		}
		sam := strings.ToLower(strings.TrimSpace(stored.SAM))
		if sam == "" {
			return nil
		}
		summary := groupGIDSummary{
			SAM:         sam,
			Members:     i.normalizeMembersForSummary(stored.Members),
			MemberCount: int(stored.MemberCount),
			DN:          strings.TrimSpace(stored.DN),
		}
		if len(summary.Members) > 0 {
			summary.MemberCount = len(summary.Members)
		}
		summaries = append(summaries, summary)
		return nil
	})

	if len(summaries) == 0 {
		return nil
	}

	sort.Slice(summaries, func(a, b int) bool {
		return summaries[a].SAM < summaries[b].SAM
	})

	return summaries
}

func (i *index) ListUserSAMs() []string {
	i.expireHints()
	if i.store != nil {
		return i.freshSAMs(false, false)
	}
	i.mu.RLock()
	if len(i.userSAM) > 0 {
		sams := make([]string, 0, len(i.userSAM))
		for sam := range i.userSAM {
			if sam == "" {
				continue
			}
			sams = append(sams, sam)
		}
		i.mu.RUnlock()
		sort.Strings(sams)
		return sams
	}
	i.mu.RUnlock()

	if i.store == nil {
		return nil
	}

	prefix := idxUserSAMPrefix + i.dnsDomain + ":"
	sams := make([]string, 0)
	_ = i.store.IterateJSONPrefix(prefix, func() any { return &indexValue{} }, func(key string, value any) error {
		sam := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(key, prefix)))
		if sam == "" {
			return nil
		}
		sams = append(sams, sam)
		if stored, ok := value.(*indexValue); ok && stored != nil {
			dn := strings.TrimSpace(stored.DN)
			if dn != "" {
				i.mu.Lock()
				i.userSAM[sam] = dn
				i.mu.Unlock()
			}
		}
		return nil
	})

	if len(sams) == 0 {
		return nil
	}

	sort.Strings(sams)
	return sams
}

func (i *index) ListEligibleUserSAMs() []string {
	i.expireHints()
	if i.store != nil {
		return i.freshSAMs(false, true)
	}
	i.mu.RLock()
	if len(i.listUserSAM) > 0 {
		sams := make([]string, 0, len(i.listUserSAM))
		for sam := range i.listUserSAM {
			if sam == "" {
				continue
			}
			sams = append(sams, sam)
		}
		i.mu.RUnlock()
		sort.Strings(sams)
		return sams
	}
	i.mu.RUnlock()

	if i.store == nil {
		return nil
	}

	prefix := idxListUserSAMPrefix + i.dnsDomain + ":"
	sams := make([]string, 0)
	_ = i.store.IterateJSONPrefix(prefix, func() any { return &indexValue{} }, func(key string, _ any) error {
		sam := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(key, prefix)))
		if sam == "" {
			return nil
		}
		sams = append(sams, sam)
		i.mu.Lock()
		i.listUserSAM[sam] = struct{}{}
		i.mu.Unlock()
		return nil
	})

	if len(sams) == 0 {
		return nil
	}

	sort.Strings(sams)
	return sams
}

func (i *index) ListEligibleGroupSAMs() []string {
	i.expireHints()
	if i.store != nil {
		return i.freshSAMs(true, true)
	}
	i.mu.RLock()
	if len(i.listGroupSAM) > 0 {
		sams := make([]string, 0, len(i.listGroupSAM))
		for sam := range i.listGroupSAM {
			if sam == "" {
				continue
			}
			sams = append(sams, sam)
		}
		i.mu.RUnlock()
		sort.Strings(sams)
		return sams
	}
	i.mu.RUnlock()

	if i.store == nil {
		return nil
	}

	prefix := idxListGroupSAMPrefix + i.dnsDomain + ":"
	sams := make([]string, 0)
	_ = i.store.IterateJSONPrefix(prefix, func() any { return &indexValue{} }, func(key string, _ any) error {
		sam := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(key, prefix)))
		if sam == "" {
			return nil
		}
		sams = append(sams, sam)
		i.mu.Lock()
		i.listGroupSAM[sam] = struct{}{}
		i.mu.Unlock()
		return nil
	})

	if len(sams) == 0 {
		return nil
	}

	sort.Strings(sams)
	return sams
}

func (i *index) setListUserSAM(sam string, dn string) {
	if !i.admitHint([]string{sam, dn}) {
		return
	}
	sam = strings.ToLower(strings.TrimSpace(sam))
	dn = strings.TrimSpace(dn)
	if sam == "" {
		return
	}

	i.mu.Lock()
	i.listUserSAM[sam] = struct{}{}
	i.mu.Unlock()

	if i.store == nil {
		return
	}
	i.persistHint(i.key(idxListUserSAMPrefix, sam), indexValue{DN: dn})
}

func (i *index) clearListUserSAM(sam string) {
	sam = strings.ToLower(strings.TrimSpace(sam))
	if sam == "" {
		return
	}

	i.mu.Lock()
	delete(i.listUserSAM, sam)
	i.mu.Unlock()

	if i.store == nil {
		return
	}
	_ = i.store.Delete(i.key(idxListUserSAMPrefix, sam))
}

func (i *index) setListGroupSAM(sam string, dn string) {
	if !i.admitHint([]string{sam, dn}) {
		return
	}
	sam = strings.ToLower(strings.TrimSpace(sam))
	dn = strings.TrimSpace(dn)
	if sam == "" {
		return
	}

	i.mu.Lock()
	i.listGroupSAM[sam] = struct{}{}
	i.mu.Unlock()

	if i.store == nil {
		return
	}
	i.persistHint(i.key(idxListGroupSAMPrefix, sam), indexValue{DN: dn})
}

func (i *index) clearListGroupSAM(sam string) {
	sam = strings.ToLower(strings.TrimSpace(sam))
	if sam == "" {
		return
	}

	i.mu.Lock()
	delete(i.listGroupSAM, sam)
	i.mu.Unlock()

	if i.store == nil {
		return
	}
	_ = i.store.Delete(i.key(idxListGroupSAMPrefix, sam))
}

func (i *index) GetListUsersRefreshedAt() time.Time {
	return i.getMetaTimestamp(idxListUsersMetaKey)
}

func (i *index) SetListUsersRefreshedAt(ts time.Time) {
	i.setMetaTimestamp(idxListUsersMetaKey, ts)
}

func (i *index) GetListGroupsRefreshedAt() time.Time {
	return i.getMetaTimestamp(idxListGroupsMetaKey)
}

func (i *index) SetListGroupsRefreshedAt(ts time.Time) {
	i.setMetaTimestamp(idxListGroupsMetaKey, ts)
}

func (i *index) getMetaTimestamp(prefix string) time.Time {
	if i.store == nil {
		return time.Time{}
	}
	key := i.metaKey(prefix)
	if key == "" {
		return time.Time{}
	}

	var v indexTimestampValue
	found, _ := i.store.GetJSON(key, &v)
	if !found || v.Unix <= 0 {
		return time.Time{}
	}

	return time.Unix(v.Unix, 0).UTC()
}

func (i *index) setMetaTimestamp(prefix string, ts time.Time) {
	if i.store == nil {
		return
	}
	key := i.metaKey(prefix)
	if key == "" {
		return
	}
	if ts.IsZero() {
		_ = i.store.Delete(key)
		return
	}
	i.persistHint(key, indexTimestampValue{Unix: ts.UTC().Unix()})
}

func (i *index) GetSAMByDN(dn string) string {
	i.expireHints()
	if i.store != nil {
		record, found, _ := ldapcache.LoadObjectRecordByDN(dn)
		if found {
			return strings.ToLower(firstNonEmpty(record.Attributes["samaccountname"]))
		}
		return ""
	}
	dn = strings.ToLower(strings.TrimSpace(dn))
	if dn == "" {
		return ""
	}

	i.mu.RLock()
	if sam := i.dnSAM[dn]; sam != "" {
		i.mu.RUnlock()
		return sam
	}
	i.mu.RUnlock()

	if i.store == nil {
		return ""
	}

	var v indexValue
	found, _ := i.store.GetJSON(i.dnKey(idxDNSAMPrefix, dn), &v)
	if !found {
		return ""
	}

	sam := strings.ToLower(strings.TrimSpace(v.DN))
	if sam == "" {
		return ""
	}

	i.mu.Lock()
	i.dnSAM[dn] = sam
	i.mu.Unlock()
	return sam
}

func (i *index) GetUIDByDN(dn string) uint32 {
	i.expireHints()
	if i.store != nil {
		record, found, _ := ldapcache.LoadObjectRecordByDN(dn)
		if found {
			return recordPOSIXIDHint(record, "uidNumber")
		}
		return 0
	}
	dn = strings.ToLower(strings.TrimSpace(dn))
	if dn == "" {
		return 0
	}

	i.mu.RLock()
	if uid := i.dnUID[dn]; uid != 0 {
		i.mu.RUnlock()
		return uid
	}
	i.mu.RUnlock()

	if i.store == nil {
		return 0
	}

	var v numericIndexValue
	found, _ := i.store.GetJSON(i.dnKey(idxDNUIDPrefix, dn), &v)
	if !found || v.Value == 0 {
		return 0
	}

	i.mu.Lock()
	i.dnUID[dn] = v.Value
	i.mu.Unlock()
	return v.Value
}

func (i *index) GetGIDByDN(dn string) uint32 {
	i.expireHints()
	if i.store != nil {
		record, found, _ := ldapcache.LoadObjectRecordByDN(dn)
		if found {
			return recordPOSIXIDHint(record, "gidNumber")
		}
		return 0
	}
	dn = strings.ToLower(strings.TrimSpace(dn))
	if dn == "" {
		return 0
	}

	i.mu.RLock()
	if gid := i.dnGID[dn]; gid != 0 {
		i.mu.RUnlock()
		return gid
	}
	i.mu.RUnlock()

	if i.store == nil {
		return 0
	}

	var v numericIndexValue
	found, _ := i.store.GetJSON(i.dnKey(idxDNGIDPrefix, dn), &v)
	if !found || v.Value == 0 {
		return 0
	}

	i.mu.Lock()
	i.dnGID[dn] = v.Value
	i.mu.Unlock()
	return v.Value
}

func (i *index) GetUserGroupsBySAM(sam string) []uint32 {
	i.expireHints()
	if i.store != nil {
		return nil
	}
	sam = strings.ToLower(strings.TrimSpace(sam))
	if sam == "" {
		return nil
	}

	i.mu.RLock()
	if gids, ok := i.userGroups[sam]; ok {
		out := append([]uint32(nil), gids...)
		i.mu.RUnlock()
		return out
	}
	i.mu.RUnlock()

	if i.store == nil {
		return nil
	}

	var v uint32ListValue
	found, _ := i.store.GetJSON(i.key(idxUserGroupsPrefix, sam), &v)
	if !found {
		return nil
	}

	out := append([]uint32(nil), v.Values...)
	i.mu.Lock()
	i.userGroups[sam] = append([]uint32(nil), out...)
	i.mu.Unlock()
	return out
}

func (i *index) set(prefix string, sam string, dn string) {
	if !i.admitHint([]string{sam, dn}) {
		return
	}
	sam = strings.ToLower(strings.TrimSpace(sam))
	dn = strings.TrimSpace(dn)
	if sam == "" || dn == "" {
		return
	}
	if prefix == idxUserSAMPrefix {
		i.mu.Lock()
		i.userSAM[sam] = dn
		i.mu.Unlock()
	} else if prefix == idxGroupSAMPrefix {
		i.mu.Lock()
		i.groupSAM[sam] = dn
		i.mu.Unlock()
	}

	if i.store == nil {
		return
	}
	i.persistHint(i.key(prefix, sam), indexValue{DN: dn})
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

	if i.store == nil {
		return
	}
	i.persistHint(i.key(idxUserSIDPrefix, sid), indexValue{DN: dn})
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

	if i.store == nil {
		return
	}
	i.persistHint(i.key(idxGroupSIDPrefix, sid), indexValue{DN: dn})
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

	if i.store == nil {
		return
	}
	i.persistHint(i.key(idxGroupSAMGIDPrefix, sam), numericIndexValue{Value: gid})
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

	if i.store == nil {
		return
	}
	i.persistHint(i.numericKey(idxUserUIDPrefix, uid), indexValue{DN: dn})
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

	if i.store == nil {
		return
	}
	i.persistHint(i.numericKey(idxGroupGIDPrefix, gid), indexValue{DN: dn})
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

	s := groupGIDSummary{SAM: sam, Members: memberSAMs, MemberCount: memberCount, DN: dn}
	i.mu.Lock()
	i.groupGIDHot[gid] = s
	i.mu.Unlock()

	if i.store == nil {
		return
	}
	i.persistHint(i.numericKey(idxGroupGIDHotPrefix, gid), groupGIDSummaryValue{
		SAM:         sam,
		Members:     append([]string(nil), memberSAMs...),
		MemberCount: uint32(memberCount),
		DN:          dn,
	})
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

	if i.store == nil {
		return
	}
	i.persistHint(i.dnKey(idxDNSAMPrefix, dn), indexValue{DN: sam})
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

	if i.store == nil {
		return
	}
	i.persistHint(i.dnKey(idxDNUIDPrefix, dn), numericIndexValue{Value: uid})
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

	if i.store == nil {
		return
	}
	i.persistHint(i.dnKey(idxDNGIDPrefix, dn), numericIndexValue{Value: gid})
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

	if i.store == nil {
		return
	}
	i.persistHint(i.key(idxUserGroupsPrefix, sam), uint32ListValue{Values: cloned})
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
	if uid := recordPOSIXIDHint(rec, "uidNumber"); uid != 0 {
		i.setDNUID(rec.DN, uid)
	}
	if gid := recordPOSIXIDHint(rec, "gidNumber"); gid != 0 {
		i.setDNGID(rec.DN, gid)
	}

	isUser := containsFold(objClasses, "user")
	isGroup := containsFold(objClasses, "group")
	canonicalSID := normalizeSIDKey(firstNonEmpty(attrs["objectsid"]))
	if isUser {
		i.set(idxUserSAMPrefix, sam, rec.DN)
		i.setUserSID(canonicalSID, rec.DN)
		if uid := recordPOSIXIDHint(rec, "uidNumber"); uid != 0 {
			i.setUserUID(uid, rec.DN)
		}
		if isEligibleListUserRecord(rec) {
			i.setListUserSAM(sam, rec.DN)
		} else {
			i.clearListUserSAM(sam)
		}
	}
	if isGroup {
		i.set(idxGroupSAMPrefix, sam, rec.DN)
		i.setGroupSID(canonicalSID, rec.DN)
		if gid := recordPOSIXIDHint(rec, "gidNumber"); gid != 0 {
			members := attrs["member"]
			if memberUIDs := attrs["memberuid"]; len(memberUIDs) > 0 {
				members = memberUIDs
			} else if sfuMemberUIDs := attrs["mssfu30memberuid"]; len(sfuMemberUIDs) > 0 {
				members = sfuMemberUIDs
			}
			i.setGroupSAMGID(sam, gid)
			i.setGroupGID(gid, rec.DN)
			i.setGroupSummaryByGID(gid, sam, members, rec.DN)
		}
		if isEligibleListGroupRecord(rec) {
			i.setListGroupSAM(sam, rec.DN)
		} else {
			i.clearListGroupSAM(sam)
		}
	}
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

	if rec, found, err := ldapcache.LoadObjectRecordByDN(member); err == nil && found {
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

func recordPOSIXIDHint(rec ldapcache.ObjectRecord, attribute string) uint32 {
	id, err := ldapattr.POSIXID(recordToEntry(rec), attribute)
	if err != nil {
		logging.Debugf("[DOMAIN] Excluding invalid numeric index hint: %v", err)
		return 0
	}
	return id
}

func (i *index) expireHints() {
	i.mu.Lock()
	defer i.mu.Unlock()
	count := len(i.userSAM) + len(i.groupSAM) + len(i.userSID) + len(i.groupSID) + len(i.groupSAMGID) + len(i.userUID) + len(i.groupGID) + len(i.groupGIDHot) + len(i.dnSAM) + len(i.dnUID) + len(i.dnGID) + len(i.userGroups) + len(i.listUserSAM) + len(i.listGroupSAM)
	if i.now().Sub(i.cacheAt) < ldapcache.CurrentPolicy().TTL && count < 16000 && i.hintBytes <= 16<<20 {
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
	if err != nil || len(body) > 1<<20 {
		return false
	}
	i.expireHints()
	i.mu.Lock()
	defer i.mu.Unlock()
	size := len(body)*2 + 256
	if i.hintBytes+size > 16<<20 {
		i.resetHintsLocked()
	}
	i.hintBytes += size
	return true
}

func (i *index) persistHint(key string, value any) {
	if !strings.HasPrefix(key, idxListUsersMetaKey) && !strings.HasPrefix(key, idxListGroupsMetaKey) {
		return
	}
	_ = i.store.SetJSONBounded(key, "domain:idx:", value, time.Now().Add(ldapcache.CurrentPolicy().TTL), 32, 32<<10)
}

func (i *index) freshSAMs(groups, eligible bool) []string {
	var names []string
	_ = ldapcache.IterateObjectRecords(func(record ldapcache.ObjectRecord) error {
		if ldapcache.DomainForDN(record.DN) != i.dnsDomain {
			return nil
		}
		class := "user"
		if groups {
			class = "group"
		}
		if !containsFold(record.Attributes["objectclass"], class) {
			return nil
		}
		if eligible && ((!groups && !isEligibleListUserRecord(record)) || (groups && !isEligibleListGroupRecord(record))) {
			return nil
		}
		if name := strings.ToLower(firstNonEmpty(record.Attributes["samaccountname"])); name != "" {
			names = append(names, name)
		}
		return nil
	})
	sort.Strings(names)
	return names
}

func (i *index) freshDN(attribute, value, class string) string {
	dn := ldapcache.FindDN(i.dnsDomain, attribute, value)
	record, found, _ := ldapcache.LoadObjectRecordByDN(dn)
	if found && containsFold(record.Attributes["objectclass"], class) {
		return dn
	}
	return ""
}

func firstNonEmpty(values []string) string {
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" {
			return v
		}
	}
	return ""
}

func containsFold(values []string, want string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	for _, v := range values {
		if strings.ToLower(strings.TrimSpace(v)) == want {
			return true
		}
	}
	return false
}
