package domain

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/sidmapper"
	gldap "github.com/otuschhoff/ldap/v3"
)

const (
	dnIndexVerifyInterval    = 30 * time.Second
	dnIndexVerifyMinInterval = 2 * time.Minute
	dnIndexVerifyBatchSize   = 256
	dnIndexVerifyMaxPending  = 1024
	dnVerifyUIDAttribute     = attrUIDNumber
	dnVerifyGIDAttribute     = attrGIDNumber
	dnVerifyGUIDAttribute    = schema.AttrObjectGUID
	dnSAMAttribute           = schema.AttrSAMAccountName
	dnClassAttribute         = attrObjectClass
)

type dnIndexHints struct {
	sam      string
	uid, gid uint32
}

// GetSAMAccountNameByDN resolves a DN to lowercase sAMAccountName.
// It uses dn->sam index first, then cached LDAP object records, and finally LDAP lookup.
// The LDAP fallback accepts only one matching entry and no referrals.
// This best-effort API returns no name on cancellation. Cancellation does not undo
// a hint update or verification already admitted before it was observed.
func (d *Domain) GetSAMAccountNameByDN(dn string) string {
	ctx := d.queryContext()
	name := d.samAccountNameByDN(ctx, dn)
	if err := ctx.Err(); err != nil {
		d.logger.Debugf("[DOMAIN] DN name resolution cancelled: %v", err)
		return ""
	}
	return name
}

func (d *Domain) samAccountNameByDN(ctx context.Context, dn string) string {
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

	if sam := d.cachedSAMAccountNameByDN(ctx, dn); sam != "" {
		return sam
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
		[]string{dnSAMAttribute, dnClassAttribute, dnVerifyGUIDAttribute},
		nil,
	)

	entry, err := d.searchMatchingDN(ctx, client, req, attrDistinguishedName)
	if err != nil {
		d.logger.Debugf("[DOMAIN] LDAP DN name lookup failed: %v", err)
		return ""
	}

	sam := strings.TrimSpace(entry.GetAttributeValue(dnSAMAttribute))
	if sam == "" {
		return ""
	}

	if ctx.Err() != nil {
		return ""
	}
	d.idx.setDNSAM(dn, sam)
	return strings.ToLower(sam)
}

func (d *Domain) cachedSAMAccountNameByDN(ctx context.Context, dn string) string {
	rec, found, err := d.LDAPCacheState().LoadObjectRecordByDNFromStoreContext(ctx, d.identityStore(), dn, d.cfg.Metrics)
	if err != nil || !found {
		return ""
	}
	sam := strings.TrimSpace(firstNonEmpty(rec.Attributes[attrKeySAMAccountName]))
	if sam == "" || ctx.Err() != nil {
		return ""
	}
	sam = strings.ToLower(sam)
	d.idx.setDNSAM(rec.DN, sam)
	return sam
}

// GetUIDByDN resolves an explicit UID; invalid mappings are never zero-success.
func (d *Domain) GetUIDByDN(dn string) (uint32, error) {
	return d.posixIDByDN(dn, attrUIDNumber)
}

// GetGIDByDN resolves the explicit gidNumber for a distinguished name in the
// joined domain, checking the object cache before LDAP.
func (d *Domain) GetGIDByDN(dn string) (uint32, error) {
	return d.posixIDByDN(dn, attrGIDNumber)
}

func (d *Domain) posixIDByDN(dn, attribute string) (uint32, error) {
	ctx := d.queryContext()
	if err := ldapContextError(ctx); err != nil {
		return 0, err
	}
	dn = strings.TrimSpace(dn)
	parsed, parseErr := gldap.ParseDN(dn)
	if parseErr != nil || len(parsed.RDNs) == 0 || !strings.EqualFold(ldapcache.DomainForDN(dn), d.dnsDomain) {
		return 0, &ldapattr.MappingError{Attribute: attrDistinguishedName, Kind: ldapattr.ErrInvalidMapping}
	}
	rec, found, loadErr := d.LDAPCacheState().LoadObjectRecordByDNFromStoreContext(ctx, d.identityStore(), dn, d.cfg.Metrics)
	if loadErr != nil {
		return 0, fmt.Errorf("cached DN mapping: %w", withIdentityStoreContextCause(ctx, loadErr))
	}
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return 0, contextErr
	}
	if found {
		return d.cachedPOSIXIDByDN(ctx, rec, attribute)
	}
	client, release := d.pickClient()
	defer release()
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return 0, contextErr
	}
	if client == nil || client.LDAPConn() == nil {
		return 0, &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrIdentityNotFound}
	}
	req := gldap.NewSearchRequest(
		dn, gldap.ScopeBaseObject, gldap.NeverDerefAliases, 0, 5, false,
		"(objectClass=*)", []string{attribute, dnClassAttribute, dnVerifyGUIDAttribute}, nil,
	)
	entry, searchErr := d.searchMatchingDN(ctx, client, req, attribute)
	if searchErr != nil {
		return 0, searchErr
	}
	return d.validateLiveMemberID(ctx, client, entry, attribute)
}

// memberIDClass treats a user's primary gidNumber as a user attribute,
// not as an assertion that the user is the group owning that GID.
func memberIDClass(classes []string, attribute string) string {
	if attribute == attrGIDNumber && containsFold(classes, objectClassGroup) {
		return objectClassGroup
	}
	if containsFold(classes, objectClassUser) {
		return objectClassUser
	}
	return ""
}

func (d *Domain) cachedPOSIXIDByDN(ctx context.Context, rec ldapcache.ObjectRecord, attribute string) (uint32, error) {
	entry := recordToEntry(rec)
	id, err := ldapattr.POSIXID(entry, attribute)
	if err != nil {
		return 0, fmt.Errorf("decode POSIX ID from cached member: %w", err)
	}
	class := memberIDClass(rec.Attributes["objectclass"], attribute)
	if class == "" {
		return 0, &ldapattr.MappingError{Attribute: attrObjectClass, Kind: ldapattr.ErrInvalidMapping}
	}
	if attribute == attrGIDNumber && class == objectClassUser {
		if contextErr := ldapContextError(ctx); contextErr != nil {
			return 0, contextErr
		}
		return id, nil
	}
	mapped, matched, err := d.cachedMappedEntry(class, attribute, strconv.FormatUint(uint64(id), 10))
	if err != nil {
		return 0, err
	}
	if !matched {
		return 0, &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrIdentityNotFound}
	}
	if identityErr := ldapattr.SameIdentity(entry, mapped, attribute); identityErr != nil {
		return 0, fmt.Errorf("verify cached member's numeric mapping: %w", identityErr)
	}
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return 0, contextErr
	}
	return id, nil
}

func (d *Domain) validateLiveMemberID(ctx context.Context, client *ldapclient.ADClient, entry *gldap.Entry, attribute string) (uint32, error) {
	if err := ldapContextError(ctx); err != nil {
		return 0, err
	}
	class := memberIDClass(entry.GetEqualFoldAttributeValues(attrObjectClass), attribute)
	if class == "" {
		return 0, &ldapattr.MappingError{Attribute: attrObjectClass, Kind: ldapattr.ErrInvalidMapping}
	}
	if attribute == attrGIDNumber && class == objectClassUser {
		if err := ldapContextError(ctx); err != nil {
			return 0, err
		}
		gid, err := ldapattr.POSIXID(entry, attribute)
		if err != nil {
			return gid, fmt.Errorf("decode member user's primary GID: %w", err)
		}
		return gid, nil
	}
	if err := sidmapper.NewMapper(client, d.baseDN).ValidateID(entry, class, attribute); err != nil {
		return 0, withIdentityStoreContextCause(ctx, err)
	}
	if err := ldapContextError(ctx); err != nil {
		return 0, err
	}
	id, err := ldapattr.POSIXID(entry, attribute)
	if err != nil {
		return id, fmt.Errorf("decode numeric ID for resolved member: %w", err)
	}
	return id, nil
}

func (d *Domain) startDNSAMVerificationLoop() {
	// Register the worker before Close can fence startup and wait for it.
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dnSAMVerifyStarted {
		return
	}
	select {
	case <-d.stopCh:
		return
	default:
	}

	d.dnSAMVerifyStarted = true
	d.wg.Go(func() {
		ticker := time.NewTicker(dnIndexVerifyInterval)
		defer ticker.Stop()

		for {
			select {
			case <-d.lifecycleCtx.Done():
				return
			case <-ticker.C:
				d.runDNIndexVerificationBatchSafe(dnIndexVerifyBatchSize)
			}
		}
	})
}

func (d *Domain) runDNIndexVerificationBatchSafe(limit int) {
	defer func() {
		if recovered := recover(); recovered != nil {
			d.errorf("[DOMAIN] DN index verification batch panicked domain=%s: %v", d.dnsDomain, recovered)
		}
	}()
	d.runDNIndexVerificationBatch(limit)
}

func (d *Domain) scheduleDNIndexVerification(ctx context.Context, dn string) {
	dn = strings.ToLower(strings.TrimSpace(dn))
	if dn == "" {
		return
	}

	d.dnSAMVerifyMu.Lock()
	defer d.dnSAMVerifyMu.Unlock()

	select {
	case <-d.stopCh:
		return
	default:
	}
	if ctx.Err() != nil {
		return
	}
	if last := d.dnSAMVerifyLast[dn]; !last.IsZero() && time.Since(last) < dnIndexVerifyMinInterval {
		return
	}
	if _, exists := d.dnSAMVerifyPending[dn]; exists {
		return
	}
	if len(d.dnSAMVerifyPending) >= dnIndexVerifyMaxPending {
		return
	}
	d.dnSAMVerifyPending[dn] = struct{}{}
	d.dnSAMVerifyQueue = append(d.dnSAMVerifyQueue, dn)
}

func (d *Domain) runDNIndexVerificationBatch(limit int) {
	if limit <= 0 {
		return
	}

	d.dnSAMVerifyMu.Lock()
	ctx := d.lifecycleCtx
	if ctx.Err() != nil {
		d.dnSAMVerifyMu.Unlock()
		return
	}
	now := time.Now()
	for dn, last := range d.dnSAMVerifyLast {
		if now.Sub(last) >= dnIndexVerifyMinInterval {
			delete(d.dnSAMVerifyLast, dn)
		}
	}
	count := min(limit, len(d.dnSAMVerifyQueue))
	dns := slices.Clone(d.dnSAMVerifyQueue[:count])
	d.dnSAMVerifyQueue = slices.Delete(d.dnSAMVerifyQueue, 0, count)
	for _, dn := range dns {
		delete(d.dnSAMVerifyPending, dn)
		d.dnSAMVerifyLast[dn] = now
	}
	d.dnSAMVerifyMu.Unlock()

	for _, dn := range dns {
		if ctx.Err() != nil {
			return
		}
		d.verifyDNIndexMappings(ctx, dn)
	}
}

func (d *Domain) verifyDNIndexMappings(ctx context.Context, dn string) {
	dn = strings.TrimSpace(dn)
	if dn == "" || ctx.Err() != nil {
		return
	}

	var indexed, empty dnIndexHints
	indexed.sam = d.idx.samByDNContext(ctx, dn)
	if ctx.Err() != nil {
		return
	}
	indexed.uid = d.idx.GetUIDByDN(dn)
	if ctx.Err() != nil {
		return
	}
	indexed.gid = d.idx.GetGIDByDN(dn)
	if indexed == empty {
		return
	}

	if !d.verifyCachedDNIndexMappings(ctx, dn, indexed) {
		d.verifyLDAPDNIndexMappings(ctx, dn)
	}
}

func (d *Domain) verifyCachedDNIndexMappings(ctx context.Context, dn string, indexed dnIndexHints) bool {
	rec, found, err := d.LDAPCacheState().LoadObjectRecordByDNFromStoreContext(ctx, d.identityStore(), dn, d.cfg.Metrics)
	if err != nil || !found {
		return false
	}
	fresh := dnIndexHints{
		sam: strings.ToLower(strings.TrimSpace(firstNonEmpty(rec.Attributes[attrKeySAMAccountName]))),
		uid: recordPOSIXIDHint(d.logger, rec, attrUIDNumber),
		gid: recordPOSIXIDHint(d.logger, rec, attrGIDNumber),
	}
	var empty dnIndexHints
	if fresh == empty {
		return false
	}
	d.updateVerifiedDNIndexHints(ctx, rec.DN, fresh, indexed)
	return true
}

func (d *Domain) verifyLDAPDNIndexMappings(ctx context.Context, dn string) {
	if ctx.Err() != nil {
		return
	}
	client, release := d.WithContext(ctx).pickClient()
	defer release()
	if ctx.Err() != nil || client == nil || client.LDAPConn() == nil {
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
		[]string{dnSAMAttribute, dnVerifyUIDAttribute, dnVerifyGIDAttribute, dnClassAttribute, dnVerifyGUIDAttribute},
		nil,
	)

	entry, err := d.searchMatchingDN(ctx, client, req, attrDistinguishedName)
	if err != nil {
		d.logger.Debugf("[DOMAIN] LDAP DN verification failed: %v", err)
		return
	}

	var rec ldapcache.ObjectRecord
	rec.DN = entry.DN
	rec.Attributes = entryAttrsToLowerMap(entry)
	fresh := dnIndexHints{
		sam: strings.TrimSpace(entry.GetAttributeValue(dnSAMAttribute)),
		uid: recordPOSIXIDHint(d.logger, rec, dnVerifyUIDAttribute),
		gid: recordPOSIXIDHint(d.logger, rec, dnVerifyGIDAttribute),
	}
	var empty dnIndexHints
	d.updateVerifiedDNIndexHints(ctx, dn, fresh, empty)
}

func (d *Domain) searchMatchingDN(
	ctx context.Context,
	client *ldapclient.ADClient,
	req *gldap.SearchRequest,
	attribute string,
) (*gldap.Entry, error) {
	conn := client.LDAPConn()
	if conn == nil {
		err := gldap.NewError(gldap.ErrorNetwork, errors.New("LDAP session is not available"))
		return nil, fmt.Errorf("DN mapping search: %w", withIdentityStoreContextCause(ctx, err))
	}
	// The general searcher caches entries before the caller can validate them.
	d.cfg.Metrics.IncLDAP()
	sr, err := ldaputil.SearchContext(ctx, conn, req)
	if err != nil {
		return nil, fmt.Errorf("DN mapping search: %w", withIdentityStoreContextCause(ctx, err))
	}
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return nil, contextErr
	}
	if sr != nil && len(sr.Referrals) != 0 {
		return nil, fmt.Errorf("DN mapping search returned a referral: %w",
			&ldapattr.MappingError{Attribute: attrDistinguishedName, Kind: ldapattr.ErrInvalidMapping})
	}
	entry, err := ldapattr.EntryFromResult(sr, attribute)
	if err != nil {
		return nil, fmt.Errorf("select entry for member DN lookup: %w", err)
	}
	if err := ldapattr.SameIdentity(entry, gldap.NewEntry(req.BaseDN, nil), attrDistinguishedName); err != nil {
		return nil, fmt.Errorf("verify member lookup returned the requested DN: %w", err)
	}
	if err := ldapContextError(ctx); err != nil {
		return nil, err
	}
	if d.identityStore() != nil {
		// The cache owner reports write failures; hints remain best-effort.
		_ = d.cfg.CacheWriter.SaveProjectedEntry(client.ServerHost(), entry, req.Attributes)
	}

	return entry, nil
}

func (d *Domain) updateVerifiedDNIndexHints(ctx context.Context, dn string, fresh, indexed dnIndexHints) {
	if ctx.Err() != nil {
		return
	}
	if fresh.sam != "" && fresh.sam != indexed.sam {
		d.idx.setDNSAM(dn, fresh.sam)
	}
	if fresh.uid != 0 && fresh.uid != indexed.uid {
		d.idx.setDNUID(dn, fresh.uid)
	}
	if fresh.gid != 0 && fresh.gid != indexed.gid {
		d.idx.setDNGID(dn, fresh.gid)
	}
}
