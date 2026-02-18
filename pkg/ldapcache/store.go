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

func keyForDN(dn string) string {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return ""
	}
	return ldapObjectPrefix + strings.ToLower(dn)
}

// LoadObjectRecordByDN loads a cached/persisted record by DN.
// Returns (record, found, error).
func LoadObjectRecordByDN(dn string) (ObjectRecord, bool, error) {
	store := persist.Global()
	if store == nil {
		return ObjectRecord{}, false, nil
	}
	key := keyForDN(dn)
	if key == "" {
		return ObjectRecord{}, false, nil
	}
	var record ObjectRecord
	found, err := store.GetJSON(key, &record)
	return record, found, err
}

// IterateObjectRecords iterates over all persisted LDAP object records.
// Expired records (if any) are skipped/cleaned up by the persistence layer.
func IterateObjectRecords(onRecord func(record ObjectRecord) error) error {
	store := persist.Global()
	if store == nil {
		return nil
	}
	return store.IterateJSONPrefix(ldapObjectPrefix, func() any { return &ObjectRecord{} }, func(_ string, value any) error {
		rec, ok := value.(*ObjectRecord)
		if !ok || rec == nil {
			return nil
		}
		return onRecord(*rec)
	})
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
