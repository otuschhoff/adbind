package ldapcache

import (
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/stats"
)

const ldapObjectPrefix = "ldap:obj:v1:"

var variantAttrs = map[string]struct{}{
	"whenchanged": {},
	"usnchanged":  {},
	"usncreated":  {},
}

var debugEnabled atomic.Bool

// SetDebug enables verbose LDAP cache logging for reads/writes/misses.
func SetDebug(enabled bool) {
	debugEnabled.Store(enabled)
}

func debugf(format string, args ...any) {
	if debugEnabled.Load() {
		logging.Debugf("[LDAPCACHE] "+format, args...)
	}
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
		debugf("read miss dn=%q reason=no-store", dn)
		stats.IncLDAPCacheMiss()
		return ObjectRecord{}, false, nil
	}
	key := keyForDN(dn)
	if key == "" {
		debugf("read miss dn=%q reason=empty-dn", dn)
		stats.IncLDAPCacheMiss()
		return ObjectRecord{}, false, nil
	}
	var record ObjectRecord
	found, err := store.GetJSON(key, &record)
	if err != nil {
		debugf("read error dn=%q err=%v", dn, err)
		return record, found, err
	}
	if !found {
		debugf("read miss dn=%q", dn)
		stats.IncLDAPCacheMiss()
		return record, found, err
	}
	debugf("read hit dn=%q attrs=%d seenByDC=%d", record.DN, len(record.Attributes), len(record.SeenByDC))
	stats.IncLDAPCacheHit()
	return record, found, err
}

// IterateObjectRecords iterates over all persisted LDAP object records.
// Expired records (if any) are skipped/cleaned up by the persistence layer.
func IterateObjectRecords(onRecord func(record ObjectRecord) error) error {
	store := persist.Global()
	if store == nil {
		debugf("iterate skipped reason=no-store")
		return nil
	}
	debugf("iterate start prefix=%q", ldapObjectPrefix)
	return store.IterateJSONPrefix(ldapObjectPrefix, func() any { return &ObjectRecord{} }, func(_ string, value any) error {
		rec, ok := value.(*ObjectRecord)
		if !ok || rec == nil {
			return nil
		}
		debugf("iterate read dn=%q attrs=%d seenByDC=%d", rec.DN, len(rec.Attributes), len(rec.SeenByDC))
		return onRecord(*rec)
	})
}

func SaveEntries(dc string, entries []*ldap.Entry) {
	for _, entry := range entries {
		SaveEntry(dc, entry)
	}
}

// FlushAll removes all persisted LDAP object cache entries.
func FlushAll() error {
	store := persist.Global()
	if store == nil {
		return nil
	}
	return store.DeletePrefix(ldapObjectPrefix)
}

func SaveEntry(dc string, entry *ldap.Entry) {
	if entry == nil {
		debugf("write skipped reason=nil-entry")
		return
	}
	store := persist.Global()
	if store == nil {
		debugf("write skipped dn=%q reason=no-store", entry.DN)
		return
	}
	dn := strings.TrimSpace(entry.DN)
	if dn == "" {
		debugf("write skipped reason=empty-dn")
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
	foundExisting, err := store.GetJSON(key, &record)
	if err != nil {
		debugf("write pre-read error dn=%q err=%v", dn, err)
	}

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
		if name == "objectsid" {
			rawValues := entry.GetRawAttributeValues(attr.Name)
			if len(rawValues) > 0 {
				canonical := make([]string, 0, len(rawValues))
				for _, raw := range rawValues {
					sid := strings.TrimSpace(ldapattr.ExtractSID(string(raw)))
					if sid != "" {
						canonical = append(canonical, sid)
					}
				}
				if len(canonical) > 0 {
					values = canonical
				}
			}
		}
		if _, variant := variantAttrs[name]; variant {
			record.PerDCVariant[dc][name] = values
			continue
		}
		record.Attributes[name] = values
	}

	if err := store.SetJSON(key, &record); err != nil {
		debugf("write error dn=%q dc=%q err=%v", dn, dc, err)
		return
	}
	debugf("write dn=%q dc=%q attrs=%d variantAttrs=%d existing=%t", dn, dc, len(record.Attributes), len(record.PerDCVariant[dc]), foundExisting)
}
