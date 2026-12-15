package domain

import (
	"strings"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/ldap/v3"
)

// UpsertObjectRecord stores a cached LDAP object record and updates the in-memory index.
// It is intended for cache priming in tests and other non-network setup paths.
func (d *Domain) UpsertObjectRecord(dn string, attrs map[string][]string) {
	if d == nil {
		return
	}
	dn = strings.TrimSpace(dn)
	if dn == "" || len(attrs) == 0 {
		return
	}

	normalizedAttrs := make(map[string][]string, len(attrs))
	entry := &ldap.Entry{DN: dn}
	entry.Attributes = make([]*ldap.EntryAttribute, 0, len(attrs))
	for name, values := range attrs {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		lowerName := strings.ToLower(name)
		normalizedAttrs[lowerName] = append([]string(nil), values...)
		entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{
			Name:   name,
			Values: append([]string(nil), values...),
		})
	}

	d.cfg.CacheWriter.SaveEntry(d.dnsDomain, entry)
	if d.idx != nil {
		d.idx.MaybeIndexRecord(ldapcache.ObjectRecord{DN: dn, Attributes: normalizedAttrs})
	}
	d.watchDN(dn)
}
