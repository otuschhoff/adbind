package domain

import (
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
)

const (
	idxUserSAMPrefix  = "domain:idx:user:sam:v1:"
	idxGroupSAMPrefix = "domain:idx:group:sam:v1:"
)

type index struct {
	dnsDomain string
	store     *persist.Store

	mu       sync.RWMutex
	userSAM  map[string]string // sam(lower) -> dn
	groupSAM map[string]string // sam(lower) -> dn
}

type indexValue struct {
	DN string `json:"dn"`
}

func newIndex(dnsDomain string, store *persist.Store) *index {
	return &index{
		dnsDomain: dnsDomain,
		store:     store,
		userSAM:   make(map[string]string),
		groupSAM:  make(map[string]string),
	}
}

func (i *index) key(prefix, sam string) string {
	sam = strings.ToLower(strings.TrimSpace(sam))
	if sam == "" {
		return ""
	}
	return prefix + i.dnsDomain + ":" + sam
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

	isUser := containsFold(objClasses, "user")
	isGroup := containsFold(objClasses, "group")
	if isUser {
		i.set(idxUserSAMPrefix, sam, rec.DN)
	}
	if isGroup {
		i.set(idxGroupSAMPrefix, sam, rec.DN)
	}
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
