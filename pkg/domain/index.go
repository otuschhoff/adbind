package domain

import (
	"context"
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
	GID         uint32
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

	return ""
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

	return ""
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

	return ""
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

	return ""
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

	return 0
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

	return ""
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

	return ""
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
		return groupGIDSummary{SAM: group.Name, GID: group.GID, Members: members, MemberCount: len(members), DN: record.DN}, true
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

	return groupGIDSummary{}, false
}

func (i *index) ListGroupSummaries() ([]groupGIDSummary, error) {
	return i.listGroupSummariesContext(context.Background())
}

func (i *index) listGroupSummariesContext(ctx context.Context) ([]groupGIDSummary, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	i.expireHints()
	if i.store != nil {
		var summaries []groupGIDSummary
		err := ldapcache.IterateObjectRecordsFromStoreContext(ctx, i.store, func(record ldapcache.ObjectRecord) error {
			if ldapcache.DomainForDN(record.DN) != i.dnsDomain || !isEligibleListGroupRecord(record) {
				return nil
			}
			group := recordToGroup(record)
			if group == nil {
				return nil
			}
			members := i.normalizeMembersForSummary(group.Members)
			summaries = append(summaries, groupGIDSummary{SAM: group.Name, GID: group.GID, Members: members, MemberCount: len(members), DN: record.DN})
			return nil
		})
		if err != nil {
			return nil, err
		}
		sort.Slice(summaries, func(left, right int) bool { return summaries[left].SAM < summaries[right].SAM })
		return summaries, nil
	}
	i.mu.RLock()
	if len(i.groupGIDHot) > 0 {
		summaries := make([]groupGIDSummary, 0, len(i.groupGIDHot))
		for _, summary := range i.groupGIDHot {
			if err := ctx.Err(); err != nil {
				i.mu.RUnlock()
				return nil, err
			}
			if summary.SAM == "" {
				continue
			}
			summaries = append(summaries, cloneGroupGIDSummary(summary))
		}
		i.mu.RUnlock()
		sort.Slice(summaries, func(a, b int) bool {
			return summaries[a].SAM < summaries[b].SAM
		})
		return summaries, nil
	}
	i.mu.RUnlock()

	return nil, nil
}

func (i *index) ListUserSAMs() ([]string, error) {
	i.expireHints()
	if i.store != nil {
		return i.freshSAMs(context.Background(), false, false)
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
		return sams, nil
	}
	i.mu.RUnlock()

	return nil, nil
}

func (i *index) ListEligibleUserSAMs() ([]string, error) {
	return i.listEligibleUserSAMsContext(context.Background())
}

func (i *index) listEligibleUserSAMsContext(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	i.expireHints()
	if i.store != nil {
		return i.freshSAMs(ctx, false, true)
	}
	i.mu.RLock()
	if len(i.listUserSAM) > 0 {
		sams := make([]string, 0, len(i.listUserSAM))
		for sam := range i.listUserSAM {
			if err := ctx.Err(); err != nil {
				i.mu.RUnlock()
				return nil, err
			}
			if sam == "" {
				continue
			}
			sams = append(sams, sam)
		}
		i.mu.RUnlock()
		sort.Strings(sams)
		return sams, nil
	}
	i.mu.RUnlock()

	return nil, nil
}

func (i *index) ListEligibleGroupSAMs() ([]string, error) {
	return i.listEligibleGroupSAMsContext(context.Background())
}

func (i *index) listEligibleGroupSAMsContext(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	i.expireHints()
	if i.store != nil {
		return i.freshSAMs(ctx, true, true)
	}
	i.mu.RLock()
	if len(i.listGroupSAM) > 0 {
		sams := make([]string, 0, len(i.listGroupSAM))
		for sam := range i.listGroupSAM {
			if err := ctx.Err(); err != nil {
				i.mu.RUnlock()
				return nil, err
			}
			if sam == "" {
				continue
			}
			sams = append(sams, sam)
		}
		i.mu.RUnlock()
		sort.Strings(sams)
		return sams, nil
	}
	i.mu.RUnlock()

	return nil, nil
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
	persist.ReportFailure(persist.DomainIndex, persist.Delete, i.store.Delete(i.key(idxListUserSAMPrefix, sam)))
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
	persist.ReportFailure(persist.DomainIndex, persist.Delete, i.store.Delete(i.key(idxListGroupSAMPrefix, sam)))
}

func (i *index) GetListUsersRefreshedAt() time.Time {
	return i.getMetaTimestamp(idxListUsersMetaKey)
}

func (i *index) SetListUsersRefreshedAt(ts time.Time) error {
	return i.setMetaTimestamp(idxListUsersMetaKey, ts)
}

func (i *index) GetListGroupsRefreshedAt() time.Time {
	return i.getMetaTimestamp(idxListGroupsMetaKey)
}

func (i *index) SetListGroupsRefreshedAt(ts time.Time) error {
	return i.setMetaTimestamp(idxListGroupsMetaKey, ts)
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
	found, err := i.store.GetJSON(key, &v)
	persist.ReportFailure(persist.DomainIndex, persist.Read, err)
	if !found || err != nil {
		return time.Time{}
	}
	if v.Unix <= 0 || time.Unix(v.Unix, 0).After(time.Now()) {
		persist.ReportFailure(persist.DomainIndex, persist.Read, persist.ErrCorrupt)
		return time.Time{}
	}

	return time.Unix(v.Unix, 0).UTC()
}

func (i *index) setMetaTimestamp(prefix string, ts time.Time) error {
	if i.store == nil {
		return nil
	}
	key := i.metaKey(prefix)
	if key == "" {
		return nil
	}
	if ts.IsZero() {
		err := i.store.Delete(key)
		persist.ReportFailure(persist.DomainIndex, persist.Delete, err)
		return err
	}
	return i.persistHint(key, indexTimestampValue{Unix: ts.UTC().Unix()})
}

func (i *index) GetSAMByDN(dn string) string {
	return i.samByDNContext(context.Background(), dn)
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

	return 0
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

	return 0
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

	return nil
}

func (i *index) samByDNContext(ctx context.Context, dn string) string {
	i.expireHints()
	if i.store != nil {
		record, found, err := ldapcache.LoadObjectRecordByDNFromStoreContext(ctx, persist.Global(), dn)
		if err == nil && found {
			return strings.ToLower(firstNonEmpty(record.Attributes["samaccountname"]))
		}
		return ""
	}
	dn = strings.ToLower(strings.TrimSpace(dn))
	if dn == "" {
		return ""
	}

	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.dnSAM[dn]
}

func (i *index) freshSAMs(ctx context.Context, groups, eligible bool) ([]string, error) {
	var names []string
	err := ldapcache.IterateObjectRecordsFromStoreContext(ctx, i.store, func(record ldapcache.ObjectRecord) error {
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
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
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
