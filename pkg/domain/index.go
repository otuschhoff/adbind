package domain

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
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
	idxListUsersMetaKey   = "domain:idx:listusers:meta:v1:"
	idxListGroupsMetaKey  = "domain:idx:listgroups:meta:v1:"
)

type index struct {
	dnsDomain string
	store     *persist.Store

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
	_ = i.store.SetJSON(i.key(idxListUserSAMPrefix, sam), indexValue{DN: dn})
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
	_ = i.store.SetJSON(i.key(idxListGroupSAMPrefix, sam), indexValue{DN: dn})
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
	_ = i.store.SetJSON(key, indexTimestampValue{Unix: ts.UTC().Unix()})
}

func (i *index) GetSAMByDN(dn string) string {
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
	_ = i.store.SetJSON(i.key(prefix, sam), indexValue{DN: dn})
}

func (i *index) setUserSID(sid, dn string) {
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
	_ = i.store.SetJSON(i.key(idxUserSIDPrefix, sid), indexValue{DN: dn})
}

func (i *index) setGroupSID(sid, dn string) {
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
	_ = i.store.SetJSON(i.key(idxGroupSIDPrefix, sid), indexValue{DN: dn})
}

func (i *index) setGroupSAMGID(sam string, gid uint32) {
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
	_ = i.store.SetJSON(i.key(idxGroupSAMGIDPrefix, sam), numericIndexValue{Value: gid})
}

func (i *index) setUserUID(uid uint32, dn string) {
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
	_ = i.store.SetJSON(i.numericKey(idxUserUIDPrefix, uid), indexValue{DN: dn})
}

func (i *index) setGroupGID(gid uint32, dn string) {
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
	_ = i.store.SetJSON(i.numericKey(idxGroupGIDPrefix, gid), indexValue{DN: dn})
}

func (i *index) setGroupSummaryByGID(gid uint32, sam string, members []string, dn string) {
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
	_ = i.store.SetJSON(i.numericKey(idxGroupGIDHotPrefix, gid), groupGIDSummaryValue{
		SAM:         sam,
		Members:     append([]string(nil), memberSAMs...),
		MemberCount: uint32(memberCount),
		DN:          dn,
	})
}

func (i *index) setDNSAM(dn, sam string) {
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
	_ = i.store.SetJSON(i.dnKey(idxDNSAMPrefix, dn), indexValue{DN: sam})
}

func (i *index) setDNUID(dn string, uid uint32) {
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
	_ = i.store.SetJSON(i.dnKey(idxDNUIDPrefix, dn), numericIndexValue{Value: uid})
}

func (i *index) setDNGID(dn string, gid uint32) {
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
	_ = i.store.SetJSON(i.dnKey(idxDNGIDPrefix, dn), numericIndexValue{Value: gid})
}

func (i *index) setUserGroupsBySAM(sam string, gids []uint32) {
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
	_ = i.store.SetJSON(i.key(idxUserGroupsPrefix, sam), uint32ListValue{Values: cloned})
}

func (i *index) MaybeIndexRecord(rec ldapcache.ObjectRecord) {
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
	if uid := parseUint32Value(firstNonEmpty(attrs["uidnumber"])); uid != 0 {
		i.setDNUID(rec.DN, uid)
	}
	if gid := parseUint32Value(firstNonEmpty(attrs["gidnumber"])); gid != 0 {
		i.setDNGID(rec.DN, gid)
	}

	isUser := containsFold(objClasses, "user")
	isGroup := containsFold(objClasses, "group")
	canonicalSID := normalizeSIDKey(firstNonEmpty(attrs["objectsid"]))
	if isUser {
		i.set(idxUserSAMPrefix, sam, rec.DN)
		i.setUserSID(canonicalSID, rec.DN)
		if uid := parseUint32Value(firstNonEmpty(attrs["uidnumber"])); uid != 0 {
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
		if gid := parseUint32Value(firstNonEmpty(attrs["gidnumber"])); gid != 0 {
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

func parseUint32Value(raw string) uint32 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(v)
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
