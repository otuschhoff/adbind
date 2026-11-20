package domain

import (
	"context"
	"fmt"
	"strings"
	"time"

	gldap "github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/sidmapper"
)

const (
	dnIndexVerifyInterval    = 30 * time.Second
	dnIndexVerifyMinInterval = 2 * time.Minute
	dnIndexVerifyBatchSize   = 256
)

// GetSAMAccountNameByDN resolves a DN to lowercase sAMAccountName.
// It uses dn->sam index first, then cached LDAP object records, and finally LDAP lookup.
// This best-effort API returns no name on cancellation. Cancellation does not undo
// a hint update or verification already admitted before it was observed.
func (d *Domain) GetSAMAccountNameByDN(dn string) (name string) {
	ctx := d.queryContext()
	defer func() {
		if err := ctx.Err(); err != nil {
			logging.Debugf("[DOMAIN] DN name resolution cancelled: %v", err)
			name = ""
		}
	}()
	if ctx.Err() != nil {
		return ""
	}
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return ""
	}

	indexedSAM := d.idx.samByDNContext(ctx, dn)
	if indexedSAM != "" {
		d.scheduleDNIndexVerification(ctx, dn)
		return indexedSAM
	}

	rec, found, err := ldapcache.LoadObjectRecordByDNFromStoreContext(ctx, persist.Global(), dn)
	if err == nil && found {
		sam := strings.TrimSpace(firstNonEmpty(rec.Attributes["samaccountname"]))
		if sam != "" {
			if ctx.Err() != nil {
				return ""
			}
			lowerSAM := strings.ToLower(sam)
			d.idx.setDNSAM(rec.DN, lowerSAM)
			return lowerSAM
		}
	}

	if ctx.Err() != nil {
		return ""
	}
	client, release := d.pickClient()
	defer release()
	if ctx.Err() != nil {
		return ""
	}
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

	if ctx.Err() != nil {
		return ""
	}
	d.idx.setDNSAM(dn, sam)
	return strings.ToLower(sam)
}

// GetUIDByDN resolves an explicit UID; invalid mappings are never zero-success.
func (d *Domain) GetUIDByDN(dn string) (uint32, error) {
	return d.posixIDByDN(dn, "uidNumber")
}

func (d *Domain) GetGIDByDN(dn string) (uint32, error) {
	return d.posixIDByDN(dn, "gidNumber")
}

func (d *Domain) posixIDByDN(dn, attribute string) (uint32, error) {
	ctx := d.queryContext()
	if err := ldapContextError(ctx); err != nil {
		return 0, err
	}
	dn = strings.TrimSpace(dn)
	parsed, parseErr := gldap.ParseDN(dn)
	if parseErr != nil || len(parsed.RDNs) == 0 || !strings.EqualFold(ldapcache.DomainForDN(dn), d.dnsDomain) {
		return 0, &ldapattr.MappingError{Attribute: "distinguishedName", Kind: ldapattr.ErrInvalidMapping}
	}
	rec, found, err := ldapcache.LoadObjectRecordByDNFromStoreContext(ctx, persist.Global(), dn)
	if err != nil {
		return 0, fmt.Errorf("cached DN mapping: %w", withIdentityStoreContextCause(ctx, err))
	}
	if err := ldapContextError(ctx); err != nil {
		return 0, err
	}
	if found {
		entry := recordToEntry(rec)
		id, err := ldapattr.POSIXID(entry, attribute)
		if err != nil {
			return 0, err
		}
		class := "user"
		if attribute == "gidNumber" {
			if containsFold(rec.Attributes["objectclass"], "group") {
				class = "group"
			} else if containsFold(rec.Attributes["objectclass"], "user") {
				if err := ldapContextError(ctx); err != nil {
					return 0, err
				}
				return id, nil
			} else {
				return 0, &ldapattr.MappingError{Attribute: "objectClass", Kind: ldapattr.ErrInvalidMapping}
			}
		} else if !containsFold(rec.Attributes["objectclass"], "user") {
			return 0, &ldapattr.MappingError{Attribute: "objectClass", Kind: ldapattr.ErrInvalidMapping}
		}
		mapped, matched, err := d.cachedMappedEntry(class, attribute, fmt.Sprint(id))
		if err != nil {
			return 0, err
		}
		if !matched {
			return 0, &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrIdentityNotFound}
		}
		if err := ldapattr.SameIdentity(entry, mapped, attribute); err != nil {
			return 0, err
		}
		if err := ldapContextError(ctx); err != nil {
			return 0, err
		}
		return id, nil
	}
	client, release := d.pickClient()
	defer release()
	if err := ldapContextError(ctx); err != nil {
		return 0, err
	}
	if client == nil || client.LDAPConn() == nil {
		return 0, &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrIdentityNotFound}
	}
	req := gldap.NewSearchRequest(
		dn, gldap.ScopeBaseObject, gldap.NeverDerefAliases, 0, 5, false,
		"(objectClass=*)", []string{attribute, "objectClass"}, nil,
	)
	sr, err := client.Search(req)
	if err != nil {
		return 0, fmt.Errorf("DN mapping search: %w", withIdentityStoreContextCause(ctx, err))
	}
	if err := ldapContextError(ctx); err != nil {
		return 0, err
	}
	entry, err := ldapattr.EntryFromResult(sr, attribute)
	if err != nil {
		return 0, err
	}
	if err := ldapattr.SameIdentity(entry, &gldap.Entry{DN: dn}, "distinguishedName"); err != nil {
		return 0, err
	}
	class := "user"
	classes := entry.GetEqualFoldAttributeValues("objectClass")
	if attribute == "gidNumber" {
		if containsFold(classes, "user") && !containsFold(classes, "group") {
			if err := ldapContextError(ctx); err != nil {
				return 0, err
			}
			return ldapattr.POSIXID(entry, attribute)
		}
		if !containsFold(classes, "group") {
			return 0, &ldapattr.MappingError{Attribute: "objectClass", Kind: ldapattr.ErrInvalidMapping}
		}
		class = "group"
	} else if !containsFold(classes, "user") {
		return 0, &ldapattr.MappingError{Attribute: "objectClass", Kind: ldapattr.ErrInvalidMapping}
	}
	if err := sidmapper.NewMapper(client, d.baseDN).ValidateID(entry, class, attribute); err != nil {
		return 0, withIdentityStoreContextCause(ctx, err)
	}
	if err := ldapContextError(ctx); err != nil {
		return 0, err
	}
	return ldapattr.POSIXID(entry, attribute)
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

func (d *Domain) scheduleDNIndexVerification(ctx context.Context, dn string) {
	dn = strings.ToLower(strings.TrimSpace(dn))
	if dn == "" {
		return
	}

	now := time.Now()
	d.dnSAMVerifyMu.Lock()
	defer d.dnSAMVerifyMu.Unlock()

	if ctx.Err() != nil {
		return
	}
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
		uid := recordPOSIXIDHint(rec, "uidNumber")
		gid := recordPOSIXIDHint(rec, "gidNumber")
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
	rec := ldapcache.ObjectRecord{DN: sr.Entries[0].DN, Attributes: entryAttrsToLowerMap(sr.Entries[0])}
	uid := recordPOSIXIDHint(rec, "uidNumber")
	gid := recordPOSIXIDHint(rec, "gidNumber")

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
