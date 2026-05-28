package domain

import (
	"strings"
	"time"

	gldap "github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

const (
	dnSAMVerifyInterval    = 30 * time.Second
	dnSAMVerifyMinInterval = 2 * time.Minute
	dnSAMVerifyBatchSize   = 256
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
		d.scheduleDNSAMVerification(dn)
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

	client := d.pickClient()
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

	sr, err := client.LDAPConn().Search(req)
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

func (d *Domain) startDNSAMVerificationLoop() {
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()

		ticker := time.NewTicker(dnSAMVerifyInterval)
		defer ticker.Stop()

		for {
			select {
			case <-d.stopCh:
				return
			case <-ticker.C:
				d.runDNSAMVerificationBatch(dnSAMVerifyBatchSize)
			}
		}
	}()
}

func (d *Domain) scheduleDNSAMVerification(dn string) {
	dn = strings.ToLower(strings.TrimSpace(dn))
	if dn == "" {
		return
	}

	now := time.Now()
	d.dnSAMVerifyMu.Lock()
	defer d.dnSAMVerifyMu.Unlock()

	if last := d.dnSAMVerifyLast[dn]; !last.IsZero() && now.Sub(last) < dnSAMVerifyMinInterval {
		return
	}
	if _, exists := d.dnSAMVerifyPending[dn]; exists {
		return
	}
	d.dnSAMVerifyPending[dn] = struct{}{}
}

func (d *Domain) runDNSAMVerificationBatch(limit int) {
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
		d.verifyDNSAMMapping(dn)
	}
}

func (d *Domain) verifyDNSAMMapping(dn string) {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return
	}

	indexedSAM := d.idx.GetSAMByDN(dn)
	if indexedSAM == "" {
		return
	}

	if rec, found, err := ldapcache.LoadObjectRecordByDN(dn); err == nil && found {
		sam := strings.TrimSpace(firstNonEmpty(rec.Attributes["samaccountname"]))
		if sam != "" {
			lowerSAM := strings.ToLower(sam)
			if lowerSAM != indexedSAM {
				d.idx.setDNSAM(rec.DN, lowerSAM)
			}
			return
		}
	}

	client := d.pickClient()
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
		[]string{"sAMAccountName"},
		nil,
	)

	sr, err := client.LDAPConn().Search(req)
	if err != nil || len(sr.Entries) == 0 {
		return
	}

	sam := strings.TrimSpace(sr.Entries[0].GetAttributeValue("sAMAccountName"))
	if sam == "" {
		return
	}

	d.idx.setDNSAM(dn, sam)
}
