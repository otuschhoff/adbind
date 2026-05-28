package domain

import (
	"strings"

	gldap "github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

// GetSAMAccountNameByDN resolves a DN to lowercase sAMAccountName.
// It uses dn->sam index first, then cached LDAP object records, and finally LDAP lookup.
func (d *Domain) GetSAMAccountNameByDN(dn string) string {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return ""
	}

	indexedSAM := d.idx.GetSAMByDN(dn)

	rec, found, err := ldapcache.LoadObjectRecordByDN(dn)
	if err == nil && found {
		sam := strings.TrimSpace(firstNonEmpty(rec.Attributes["samaccountname"]))
		if sam != "" {
			lowerSAM := strings.ToLower(sam)
			if lowerSAM != indexedSAM {
				d.idx.setDNSAM(rec.DN, lowerSAM)
			}
			return lowerSAM
		}
	}

	if err == nil && !found {
		// Avoid trusting stale index entries when the backing record is absent.
		indexedSAM = ""
	}

	if indexedSAM != "" {
		return indexedSAM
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
