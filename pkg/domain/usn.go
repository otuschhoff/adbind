package domain

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func (d *Domain) pollUSNLoop(interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()

	for {
		select {
		case <-d.stopCh:
			return
		case <-t.C:
			d.pollOnce()
		}
	}
}

func (d *Domain) pollOnce() {
	d.mu.RLock()
	clients := make(map[string]*ldapclient.ADClient, len(d.dcClients))
	for fqdn, c := range d.dcClients {
		clients[fqdn] = c
	}
	d.mu.RUnlock()

	for fqdn, c := range clients {
		if c == nil {
			continue
		}
		usn, err := readHighestCommittedUSN(c)
		if err != nil {
			continue
		}

		var prev uint64
		d.mu.RLock()
		prev = d.lastUSN[fqdn]
		d.mu.RUnlock()
		if usn <= prev {
			continue
		}

		_ = d.refreshListUsersByUSNDelta(fqdn, prev)
		_ = d.refreshListGroupsByUSNDelta(fqdn, prev)

		d.mu.Lock()
		d.lastUSN[fqdn] = usn
		d.mu.Unlock()

		// If the USN moved, refresh objects that we have previously served from cache.
		d.refreshWatchedObjectsForDC(fqdn)
	}
}

func (d *Domain) refreshListUsersByUSNDelta(dcFQDN string, prevUSN uint64) error {
	d.mu.RLock()
	client := d.dcClients[dcFQDN]
	d.mu.RUnlock()
	if client == nil || prevUSN == 0 {
		return nil
	}

	conn := client.LDAPConn()
	if conn == nil {
		return fmt.Errorf("ldap conn is nil")
	}

	minUSN := prevUSN + 1
	filter := fmt.Sprintf("(&(objectClass=user)(objectCategory=person)(uSNChanged>=%d))", minUSN)
	req := &ldap.SearchRequest{
		BaseDN:       d.baseDN,
		Scope:        ldap.ScopeWholeSubtree,
		DerefAliases: ldap.NeverDerefAliases,
		SizeLimit:    0,
		TimeLimit:    20,
		TypesOnly:    false,
		Filter:       filter,
		Attributes:   []string{"*", "+", "whenChanged", "uSNChanged", "uSNCreated"},
	}

	sr, err := conn.Search(req)
	if err != nil {
		logging.Debugf("[DOMAIN] LIST_USERS USN delta refresh failed dc=%s minUSN=%d err=%v", dcFQDN, minUSN, err)
		return err
	}
	if len(sr.Entries) == 0 {
		return nil
	}

	updated := 0
	for _, entry := range sr.Entries {
		if entry == nil {
			continue
		}
		attrs := entryAttrsToLowerMap(entry)
		rec := ldapcache.ObjectRecord{DN: entry.DN, Attributes: attrs}
		ldapcache.SaveEntry(dcFQDN, entry)
		d.idx.MaybeIndexRecord(rec)
		updated++
	}

	logging.Debugf("[DOMAIN] LIST_USERS USN delta refresh updated=%d dc=%s minUSN=%d", updated, dcFQDN, minUSN)
	return nil
}

func (d *Domain) refreshListGroupsByUSNDelta(dcFQDN string, prevUSN uint64) error {
	d.mu.RLock()
	client := d.dcClients[dcFQDN]
	d.mu.RUnlock()
	if client == nil || prevUSN == 0 {
		return nil
	}

	conn := client.LDAPConn()
	if conn == nil {
		return fmt.Errorf("ldap conn is nil")
	}

	minUSN := prevUSN + 1
	filter := fmt.Sprintf("(&(objectClass=group)(uSNChanged>=%d))", minUSN)
	req := &ldap.SearchRequest{
		BaseDN:       d.baseDN,
		Scope:        ldap.ScopeWholeSubtree,
		DerefAliases: ldap.NeverDerefAliases,
		SizeLimit:    0,
		TimeLimit:    20,
		TypesOnly:    false,
		Filter:       filter,
		Attributes:   []string{"*", "+", "whenChanged", "uSNChanged", "uSNCreated"},
	}

	sr, err := conn.Search(req)
	if err != nil {
		logging.Debugf("[DOMAIN] LIST_GROUPS USN delta refresh failed dc=%s minUSN=%d err=%v", dcFQDN, minUSN, err)
		return err
	}
	if len(sr.Entries) == 0 {
		return nil
	}

	updated := 0
	for _, entry := range sr.Entries {
		if entry == nil {
			continue
		}
		attrs := entryAttrsToLowerMap(entry)
		rec := ldapcache.ObjectRecord{DN: entry.DN, Attributes: attrs}
		ldapcache.SaveEntry(dcFQDN, entry)
		d.idx.MaybeIndexRecord(rec)
		updated++
	}

	logging.Debugf("[DOMAIN] LIST_GROUPS USN delta refresh updated=%d dc=%s minUSN=%d", updated, dcFQDN, minUSN)
	return nil
}

func (d *Domain) maxCachedUSNForUsers() uint64 {
	var maxUSN uint64
	_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
		if !containsFold(rec.Attributes["objectclass"], "user") {
			return nil
		}
		usn := recordUSNChanged(rec)
		if usn > maxUSN {
			maxUSN = usn
		}
		return nil
	})
	return maxUSN
}

func (d *Domain) maxCachedUSNForGroups() uint64 {
	var maxUSN uint64
	_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
		if !containsFold(rec.Attributes["objectclass"], "group") {
			return nil
		}
		usn := recordUSNChanged(rec)
		if usn > maxUSN {
			maxUSN = usn
		}
		return nil
	})
	return maxUSN
}

func recordUSNChanged(rec ldapcache.ObjectRecord) uint64 {
	raw := strings.TrimSpace(firstNonEmpty(rec.Attributes["usnchanged"]))
	if raw == "" {
		raw = strings.TrimSpace(firstNonEmpty(rec.Attributes["usncreated"]))
	}
	if raw == "" {
		return 0
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func readHighestCommittedUSN(c *ldapclient.ADClient) (uint64, error) {
	conn := c.LDAPConn()
	if conn == nil {
		return 0, fmt.Errorf("ldap conn is nil")
	}

	// RootDSE is queried with empty base DN and base scope.
	req := &ldap.SearchRequest{
		BaseDN:       "",
		Scope:        ldap.ScopeBaseObject,
		DerefAliases: ldap.NeverDerefAliases,
		SizeLimit:    1,
		TimeLimit:    5,
		TypesOnly:    false,
		Filter:       "(objectClass=*)",
		Attributes:   []string{"highestCommittedUSN"},
	}

	sr, err := conn.Search(req)
	if err != nil {
		return 0, err
	}
	if len(sr.Entries) == 0 {
		return 0, fmt.Errorf("rootDSE search returned no entries")
	}
	val := strings.TrimSpace(sr.Entries[0].GetAttributeValue("highestCommittedUSN"))
	if val == "" {
		return 0, fmt.Errorf("highestCommittedUSN missing")
	}
	usn, err := strconv.ParseUint(val, 10, 64)
	if err != nil {
		return 0, err
	}
	return usn, nil
}

func (d *Domain) refreshWatchedObjectsForDC(dcFQDN string) {
	d.mu.RLock()
	client := d.dcClients[dcFQDN]
	watched := make([]string, 0, len(d.watchedDN))
	for dn := range d.watchedDN {
		watched = append(watched, dn)
	}
	d.mu.RUnlock()

	if client == nil || len(watched) == 0 {
		return
	}

	conn := client.LDAPConn()
	if conn == nil {
		return
	}

	for _, dnLower := range watched {
		rec, found, _ := ldapcache.LoadObjectRecordByDN(dnLower)
		if !found {
			continue
		}

		req := &ldap.SearchRequest{
			BaseDN:       rec.DN,
			Scope:        ldap.ScopeBaseObject,
			DerefAliases: ldap.NeverDerefAliases,
			SizeLimit:    1,
			TimeLimit:    10,
			TypesOnly:    false,
			Filter:       "(objectClass=*)",
			Attributes:   []string{"*", "+", "whenChanged", "uSNChanged", "uSNCreated"},
		}

		sr, err := conn.Search(req)
		if err != nil {
			continue
		}
		if len(sr.Entries) == 0 {
			continue
		}

		ldapcache.SaveEntry(dcFQDN, sr.Entries[0])
		d.idx.MaybeIndexRecord(ldapcache.ObjectRecord{
			DN:         sr.Entries[0].DN,
			Attributes: entryAttrsToLowerMap(sr.Entries[0]),
		})
	}

	logging.Debugf("[DOMAIN] Refreshed %d watched objects for dc=%s", len(watched), dcFQDN)
}

func entryAttrsToLowerMap(e *ldap.Entry) map[string][]string {
	m := make(map[string][]string)
	if e == nil {
		return m
	}
	for _, a := range e.Attributes {
		if a == nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(a.Name))
		if name == "" {
			continue
		}
		m[name] = append([]string(nil), a.Values...)
	}
	return m
}
