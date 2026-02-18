package ldapcache

import (
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/persist"
)

const ldapObjectPrefix = "ldap:obj:v1:"

var variantAttrs = map[string]struct{}{
	"whenchanged": {},
	"usnchanged":  {},
	"usncreated":  {},
}

type ObjectRecord struct {
	DN           string                         `json:"dn"`
	UpdatedAt    time.Time                      `json:"updated_at"`
	Attributes   map[string][]string            `json:"attributes,omitempty"`
	PerDCVariant map[string]map[string][]string `json:"per_dc_variant,omitempty"`
	SeenByDC     map[string]time.Time           `json:"seen_by_dc,omitempty"`
}

func SaveEntries(dc string, entries []*ldap.Entry) {
	for _, entry := range entries {
		SaveEntry(dc, entry)
	}
}

func SaveEntry(dc string, entry *ldap.Entry) {
	if entry == nil {
		return
	}
	store := persist.Global()
	if store == nil {
		return
	}
	dn := strings.TrimSpace(entry.DN)
	if dn == "" {
		return
	}
	dc = strings.ToLower(strings.TrimSpace(dc))
	if dc == "" {
		dc = "unknown"
	}

	key := ldapObjectPrefix + strings.ToLower(dn)
	record := ObjectRecord{
		DN:           dn,
		UpdatedAt:    time.Now().UTC(),
		Attributes:   map[string][]string{},
		PerDCVariant: map[string]map[string][]string{},
		SeenByDC:     map[string]time.Time{},
	}
	_, _ = store.GetJSON(key, &record)

	if record.Attributes == nil {
		record.Attributes = map[string][]string{}
	}
	if record.PerDCVariant == nil {
		record.PerDCVariant = map[string]map[string][]string{}
	}
	if record.SeenByDC == nil {
		record.SeenByDC = map[string]time.Time{}
	}

	record.DN = dn
	record.UpdatedAt = time.Now().UTC()
	record.SeenByDC[dc] = record.UpdatedAt

	if _, ok := record.PerDCVariant[dc]; !ok {
		record.PerDCVariant[dc] = map[string][]string{}
	}

	for _, attr := range entry.Attributes {
		if attr == nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(attr.Name))
		if name == "" {
			continue
		}
		values := append([]string(nil), attr.Values...)
		if _, variant := variantAttrs[name]; variant {
			record.PerDCVariant[dc][name] = values
			continue
		}
		record.Attributes[name] = values
	}

	_ = store.SetJSON(key, &record)
}
