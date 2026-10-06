package domain

import (
	"strings"
	"time"

	gldap "github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

const (
	dnIndexVerifyInterval    = 30 * time.Second
	dnIndexVerifyMinInterval = 2 * time.Minute
	dnIndexVerifyBatchSize   = 256
)

// GetSAMAccountNameByDN resolves a DN to lowercase sAMAccountName.
// It uses dn->sam index first, then cached LDAP object records, and finally LDAP lookup.
func (d *Domain) GetSAMAccountNameByDN(dn string) string {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return ""
	}

	indexedSAM := d.idx.GetSAMByDN(dn)
	if indexedSAM != "" {
		d.scheduleDNIndexVerification(dn)
		return indexedSAM
	}

	rec, found, err := ldapcache.LoadObjectRecordByDN(dn)
	if err == nil && found {
		sam := strings.TrimSpace(firstNonEmpty(rec.Attributes["samaccountname"]))
		if sam != "" {
			lowerSAM := strings.ToLower(sam)
			d.idx.setDNSAM(rec.DN, lowerSAM)
			return lowerSAM
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil || client.LDAPConn() == nil {
		return ""
	}

	req := gldap.NewSearchRequest(
		dn,
		gldap.ScopeBaseObject,
		gldap.NeverDerefAliases,
		1,
		5,
		false,
		"(objectClass=*)",
		[]string{"sAMAccountName"},
		nil,
	)

	sr, err := client.Search(req)
	if err != nil || len(sr.Entries) == 0 {
		return ""
	}

	sam := strings.TrimSpace(sr.Entries[0].GetAttributeValue("sAMAccountName"))
	if sam == "" {
		return ""
	}

	d.idx.setDNSAM(dn, sam)
	return strings.ToLower(sam)
}

// GetUIDByDN resolves a DN to uidNumber using dn->uid fast path first.
func (d *Domain) GetUIDByDN(dn string) uint32 {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return 0
	}

	if indexedUID := d.idx.GetUIDByDN(dn); indexedUID != 0 {
		d.scheduleDNIndexVerification(dn)
		return indexedUID
	}

	if rec, found, err := ldapcache.LoadObjectRecordByDN(dn); err == nil && found {
		if uid := parseUint32Value(firstNonEmpty(rec.Attributes["uidnumber"])); uid != 0 {
			d.idx.setDNUID(rec.DN, uid)
			return uid
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil || client.LDAPConn() == nil {
		return 0
	}

	req := gldap.NewSearchRequest(
		dn,
		gldap.ScopeBaseObject,
		gldap.NeverDerefAliases,
		1,
		5,
		false,
		"(objectClass=*)",
		[]string{"uidNumber"},
		nil,
	)

	sr, err := client.Search(req)
	if err != nil || len(sr.Entries) == 0 {
		return 0
	}

	uid := parseUint32Value(strings.TrimSpace(sr.Entries[0].GetAttributeValue("uidNumber")))
	if uid == 0 {
		return 0
	}

	d.idx.setDNUID(dn, uid)
	return uid
}

// GetGIDByDN resolves a DN to gidNumber using dn->gid fast path first.
func (d *Domain) GetGIDByDN(dn string) uint32 {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return 0
	}

	if indexedGID := d.idx.GetGIDByDN(dn); indexedGID != 0 {
		d.scheduleDNIndexVerification(dn)
		return indexedGID
	}

	if rec, found, err := ldapcache.LoadObjectRecordByDN(dn); err == nil && found {
		if gid := parseUint32Value(firstNonEmpty(rec.Attributes["gidnumber"])); gid != 0 {
			d.idx.setDNGID(rec.DN, gid)
			return gid
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil || client.LDAPConn() == nil {
		return 0
	}

	req := gldap.NewSearchRequest(
		dn,
		gldap.ScopeBaseObject,
		gldap.NeverDerefAliases,
		1,
		5,
		false,
		"(objectClass=*)",
		[]string{"gidNumber"},
		nil,
	)

	sr, err := client.Search(req)
	if err != nil || len(sr.Entries) == 0 {
		return 0
	}

	gid := parseUint32Value(strings.TrimSpace(sr.Entries[0].GetAttributeValue("gidNumber")))
	if gid == 0 {
		return 0
	}

	d.idx.setDNGID(dn, gid)
	return gid
}

func (d *Domain) startDNSAMVerificationLoop() {
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()

		ticker := time.NewTicker(dnIndexVerifyInterval)
		defer ticker.Stop()

		for {
			select {
			case <-d.stopCh:
				return
			case <-ticker.C:
				d.runDNIndexVerificationBatch(dnIndexVerifyBatchSize)
			}
		}
	}()
}

func (d *Domain) scheduleDNIndexVerification(dn string) {
	dn = strings.ToLower(strings.TrimSpace(dn))
	if dn == "" {
		return
	}

	now := time.Now()
	d.dnSAMVerifyMu.Lock()
	defer d.dnSAMVerifyMu.Unlock()

	if last := d.dnSAMVerifyLast[dn]; !last.IsZero() && now.Sub(last) < dnIndexVerifyMinInterval {
		return
	}
	if _, exists := d.dnSAMVerifyPending[dn]; exists {
		return
	}
	d.dnSAMVerifyPending[dn] = struct{}{}
}

func (d *Domain) runDNIndexVerificationBatch(limit int) {
	if limit <= 0 {
		return
	}

	now := time.Now()
	dns := make([]string, 0, limit)

	d.dnSAMVerifyMu.Lock()
	for dn := range d.dnSAMVerifyPending {
		dns = append(dns, dn)
		delete(d.dnSAMVerifyPending, dn)
		d.dnSAMVerifyLast[dn] = now
		if len(dns) >= limit {
			break
		}
	}
	d.dnSAMVerifyMu.Unlock()

	for _, dn := range dns {
		d.verifyDNIndexMappings(dn)
	}
}

func (d *Domain) verifyDNIndexMappings(dn string) {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return
	}

	indexedSAM := d.idx.GetSAMByDN(dn)
	indexedUID := d.idx.GetUIDByDN(dn)
	indexedGID := d.idx.GetGIDByDN(dn)
	if indexedSAM == "" && indexedUID == 0 && indexedGID == 0 {
		return
	}

	if rec, found, err := ldapcache.LoadObjectRecordByDN(dn); err == nil && found {
		sam := strings.TrimSpace(firstNonEmpty(rec.Attributes["samaccountname"]))
		uid := parseUint32Value(firstNonEmpty(rec.Attributes["uidnumber"]))
		gid := parseUint32Value(firstNonEmpty(rec.Attributes["gidnumber"]))
		if sam != "" || uid != 0 || gid != 0 {
			lowerSAM := strings.ToLower(sam)
			if lowerSAM != "" && lowerSAM != indexedSAM {
				d.idx.setDNSAM(rec.DN, lowerSAM)
			}
			if uid != 0 && uid != indexedUID {
				d.idx.setDNUID(rec.DN, uid)
			}
			if gid != 0 && gid != indexedGID {
				d.idx.setDNGID(rec.DN, gid)
			}
			return
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil || client.LDAPConn() == nil {
		return
	}

	req := gldap.NewSearchRequest(
		dn,
		gldap.ScopeBaseObject,
		gldap.NeverDerefAliases,
		1,
		5,
		false,
		"(objectClass=*)",
		[]string{"sAMAccountName", "uidNumber", "gidNumber"},
		nil,
	)

	sr, err := client.Search(req)
	if err != nil || len(sr.Entries) == 0 {
		return
	}

	sam := strings.TrimSpace(sr.Entries[0].GetAttributeValue("sAMAccountName"))
	uid := parseUint32Value(strings.TrimSpace(sr.Entries[0].GetAttributeValue("uidNumber")))
	gid := parseUint32Value(strings.TrimSpace(sr.Entries[0].GetAttributeValue("gidNumber")))

	if sam != "" {
		d.idx.setDNSAM(dn, sam)
	}
	if uid != 0 {
		d.idx.setDNUID(dn, uid)
	}
	if gid != 0 {
		d.idx.setDNGID(dn, gid)
	}
}
