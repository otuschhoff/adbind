package domain

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/ldap/v3"
)

const (
	checkpointPrefix         = "ldap:checkpoint:v2:"
	refreshCheckpointVersion = 2
	refreshDCTimeout         = 5 * time.Second
)

func (d *Domain) lastFullRefreshAt(host string) (time.Time, error) {
	store := d.identityStore()
	if store == nil {
		return time.Time{}, errors.New("refresh requires durable cache persistence")
	}
	var checkpoint refreshCheckpoint
	found, err := store.GetCBOR(checkpointPrefix+d.dnsDomain+":"+strings.ToLower(host)+":"+strings.ToLower(d.baseDN), &checkpoint)
	if err != nil {
		store.ReportFailure(persist.DomainIndex, persist.Read, err)
		return time.Time{}, fmt.Errorf("read last full refresh checkpoint: %w", err)
	}
	if !found || checkpoint.Version != refreshCheckpointVersion || checkpoint.LastFullAt.IsZero() || checkpoint.LastFullAt.After(time.Now()) {
		return time.Time{}, errors.New("missing full refresh checkpoint")
	}
	return checkpoint.LastFullAt, nil
}

type refreshCheckpoint struct {
	Version                       int
	DC, NamingContext, Invocation string
	USN                           uint64
	LastFullAt                    time.Time
}

type refreshSearch func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error)

const (
	refreshSIDAttribute          = schema.AttrObjectSID
	refreshGroupTypeAttribute    = attrGroupType
	refreshDisplayNameAttribute  = "displayName"
	refreshHomeAttribute         = "homeDirectory"
	refreshUnixHomeAttribute     = "unixHomeDirectory"
	refreshShellAttribute        = "loginShell"
	refreshMemberAttribute       = attrMember
	refreshPrimaryGroupAttribute = attrPrimaryGroupID
	refreshWhenChangedAttribute  = "whenChanged"
	refreshChangedUSNAttribute   = "uSNChanged"
	refreshCreatedUSNAttribute   = "uSNCreated"
)

func refreshProjection() []string {
	return []string{
		dnClassAttribute, "objectCategory", dnVerifyGUIDAttribute, refreshSIDAttribute, dnSAMAttribute,
		dnVerifyUIDAttribute, dnVerifyGIDAttribute, refreshGroupTypeAttribute, "cn", refreshDisplayNameAttribute,
		"gecos", refreshHomeAttribute, refreshUnixHomeAttribute, refreshShellAttribute,
		refreshMemberAttribute, "memberUid", "msSFU30MemberUid", attrMemberOf,
		refreshPrimaryGroupAttribute, schema.AttrUserAccountControl, refreshWhenChangedAttribute,
		refreshChangedUSNAttribute, refreshCreatedUSNAttribute, "isDeleted", "lastKnownParent",
	}
}

func (d *Domain) refreshDC(ctx context.Context, host string, client *ldapclient.ADClient) error {
	_, err, _ := d.refreshFlights.Do(ctx, host, func(work context.Context) (any, error) {
		work, cancel := context.WithTimeout(work, refreshDCTimeout)
		defer cancel()
		if d.lifecycleCtx != nil {
			stop := context.AfterFunc(d.lifecycleCtx, cancel)
			defer stop()
		}
		search := func(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			return ldaputil.SearchContext(ctx, client.LDAPConn(), request)
		}
		current := func() bool { d.mu.RLock(); defer d.mu.RUnlock(); return d.dcClients[host] == client }
		return nil, d.refreshWithSearcher(work, host, search, current, func(operation func() error) error {
			d.mu.Lock()
			defer d.mu.Unlock()
			if d.dcClients[host] != client {
				return errors.New("obsolete refresh connection")
			}
			if err := ldapContextError(work); err != nil {
				return err
			}
			return operation()
		})
	})
	return withIdentityStoreContextCause(ctx, err)
}

const (
	refreshHighestUSN    = attrHighestCommittedUSN
	refreshServiceName   = "dsServiceName"
	refreshInvocationID  = "invocationId"
	refreshIdentityLimit = 2 // seconds
)

func readRefreshIdentity(ctx context.Context, search refreshSearch, baseDN string) (string, uint64, error) {
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return "", 0, contextErr
	}
	request := ldap.NewSearchRequest(
		"", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, refreshIdentityLimit, false, "(objectClass=*)",
		[]string{refreshHighestUSN, schema.RootDSEDefaultNamingContext, refreshServiceName, refreshInvocationID}, nil,
	)
	result, err := search(ctx, request)
	if err != nil {
		return "", 0, withIdentityStoreContextCause(ctx, err)
	}
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return "", 0, contextErr
	}
	root, err := refreshIdentityEntry(result, "")
	if err != nil {
		return "", 0, fmt.Errorf("refresh root DSE: %w", err)
	}
	namingContext, err := refreshIdentityScalar(root, schema.RootDSEDefaultNamingContext)
	if err != nil {
		return "", 0, fmt.Errorf("refresh root DSE: %w", err)
	}
	if !strings.EqualFold(namingContext, baseDN) {
		return "", 0, errors.New("naming context changed")
	}
	rawUSN, err := refreshIdentityScalar(root, refreshHighestUSN)
	if err != nil {
		return "", 0, fmt.Errorf("refresh root DSE: %w", err)
	}
	usn, err := strconv.ParseUint(rawUSN, 10, 64)
	if err != nil {
		return "", 0, fmt.Errorf("parse refresh USN: %w", err)
	}
	invocation, err := refreshIdentityScalar(root, refreshInvocationID)
	if errors.Is(err, ldapattr.ErrMissingMapping) {
		invocation, err = readRefreshServiceInvocation(ctx, search, root)
	}
	if err != nil {
		return "", 0, fmt.Errorf("refresh DC invocation identity: %w", err)
	}
	return hex.EncodeToString([]byte(invocation)), usn, nil
}

func refreshIdentityScalar(entry *ldap.Entry, attribute string) (string, error) {
	if err := ldapattr.RejectRangedAttributes(entry, attribute); err != nil {
		return "", fmt.Errorf("validate refresh identity attribute shape: %w", err)
	}
	value, err := ldapattr.SingleAttribute(entry, attribute)
	if err != nil {
		return value, fmt.Errorf("read refresh identity attribute: %w", err)
	}
	return value, nil
}

func readRefreshServiceInvocation(ctx context.Context, search refreshSearch, root *ldap.Entry) (string, error) {
	service, err := refreshIdentityScalar(root, refreshServiceName)
	if err != nil {
		return "", err
	}
	request := ldap.NewSearchRequest(
		service, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, refreshIdentityLimit, false, "(objectClass=*)",
		[]string{refreshInvocationID}, nil,
	)
	result, err := search(ctx, request)
	if err != nil {
		return "", withIdentityStoreContextCause(ctx, err)
	}
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return "", contextErr
	}
	entry, err := refreshIdentityEntry(result, service)
	if err != nil {
		return "", err
	}
	return refreshIdentityScalar(entry, refreshInvocationID)
}

func refreshIdentityEntry(result *ldap.SearchResult, expectedDN string) (*ldap.Entry, error) {
	if result == nil || len(result.Entries) != 1 || result.Entries[0] == nil {
		return nil, errors.New("expected exactly one base entry")
	}
	if len(result.Referrals) != 0 {
		return nil, errors.New("base reply contains continuation references")
	}
	entry := result.Entries[0]
	if expectedDN == "" {
		if entry.DN != "" {
			return nil, errors.New("root DSE entry has a nonempty DN")
		}
		return entry, nil
	}
	if err := matchRefreshServiceDN(expectedDN, entry.DN); err != nil {
		return nil, err
	}
	return entry, nil
}

func matchRefreshServiceDN(expectedDN, returnedDN string) error {
	want, err := ldap.ParseDN(expectedDN)
	if err != nil {
		return fmt.Errorf("invalid requested service DN: %w", err)
	}
	got, err := ldap.ParseDN(returnedDN)
	if err != nil {
		return fmt.Errorf("invalid returned service DN: %w", err)
	}
	if len(want.RDNs) == 0 || !want.EqualFold(got) {
		return errors.New("base reply DN does not match the requested service DN")
	}
	return nil
}

func validateRefreshPage(result *ldap.SearchResult, cookies map[string]bool) (*ldap.ControlPaging, error) {
	if len(result.Referrals) != 0 {
		return nil, errors.New("refresh page contains continuation references")
	}
	var paging *ldap.ControlPaging
	for _, control := range result.Controls {
		if control == nil || control.GetControlType() != ldap.ControlTypePaging {
			continue
		}
		if paging != nil {
			return nil, errors.New("refresh paging control duplicated")
		}
		var ok bool
		paging, ok = control.(*ldap.ControlPaging)
		if !ok || paging == nil {
			return nil, errors.New("refresh paging control invalid")
		}
	}
	if paging == nil {
		return nil, errors.New("refresh paging control missing")
	}
	if cookies[string(paging.Cookie)] {
		return nil, errors.New("refresh paging cookie repeated")
	}
	return paging, nil
}

func validateRefreshEntryScope(entries []*ldap.Entry, base *ldap.DN, domain string) error {
	for _, entry := range entries {
		if entry == nil {
			return errors.New("refresh page entry is nil")
		}
		dn, err := ldap.ParseDN(entry.DN)
		if err != nil {
			return fmt.Errorf("refresh page entry has invalid DN: %w", err)
		}
		inScope := base.EqualFold(dn) || base.AncestorOfFold(dn)
		if !inScope || !strings.EqualFold(ldapcache.DomainForDN(entry.DN), domain) {
			return errors.New("refresh page entry is outside the naming context")
		}
	}
	return nil
}

func (d *Domain) refreshWithSearcher(ctx context.Context, host string, search refreshSearch, current func() bool, guards ...func(func() error) error) error {
	if err := ldapContextError(ctx); err != nil {
		return err
	}
	base, err := ldap.ParseDN(d.baseDN)
	if err != nil {
		return fmt.Errorf("invalid refresh search base: %w", err)
	}
	if len(base.RDNs) == 0 {
		return errors.New("empty refresh search base")
	}
	commit := d.refreshCommitGuard(ctx, current, guards)
	store := d.identityStore()
	if store == nil {
		return errors.New("refresh requires durable cache persistence")
	}
	key := checkpointPrefix + d.dnsDomain + ":" + strings.ToLower(host) + ":" + strings.ToLower(d.baseDN)
	var previous refreshCheckpoint
	found, err := store.GetCBOR(key, &previous)
	if err != nil {
		store.ReportFailure(persist.DomainIndex, persist.Read, err)
		return fmt.Errorf("read previous ldap refresh checkpoint: %w", err)
	}
	invocation, highest, err := readRefreshIdentity(ctx, search, d.baseDN)
	if err != nil {
		return err
	}
	if connectionErr := checkRefreshConnection(ctx, current); connectionErr != nil {
		return connectionErr
	}
	full := !found || previous.requiresFull(host, d.baseDN, invocation, highest, d.LDAPCacheState().CurrentPolicy().TTL)
	if !full && highest == previous.USN {
		return nil
	}
	minimum := previous.USN + 1
	if full {
		minimum = 0
	}
	filter := fmt.Sprintf("(&(|(objectClass=user)(objectClass=group)(isDeleted=TRUE))(uSNChanged>=%d)(uSNChanged<=%d))", minimum, highest)
	scan := refreshScan{
		host: host, base: base, filter: filter, search: search, current: current,
		commit: commit, seen: make(map[string]bool), store: store,
	}
	if scanErr := d.scanRefreshPages(ctx, scan); scanErr != nil {
		return scanErr
	}
	checkpoint := refreshCheckpoint{2, host, d.baseDN, invocation, highest, previous.LastFullAt}
	if finishErr := d.finishRefresh(ctx, scan, store, key, checkpoint, full); finishErr != nil {
		return finishErr
	}
	d.rebuildIndexesFromCache()
	return nil
}

func (d *Domain) finishRefresh(ctx context.Context, scan refreshScan, store *persist.Store, key string, checkpoint refreshCheckpoint, full bool) error {
	if err := checkRefreshConnection(ctx, scan.current); err != nil {
		return err
	}
	verified, committed, err := readRefreshIdentity(ctx, scan.search, d.baseDN)
	if err != nil {
		return err
	}
	if verified != checkpoint.Invocation || committed < checkpoint.USN {
		return errors.New("DC identity changed during refresh")
	}
	return scan.commit(func() error {
		if full {
			if err := d.pruneRefreshCache(ctx, store, scan.seen); err != nil {
				return err
			}
		}
		return d.saveRefreshCheckpoint(ctx, store, key, checkpoint, full)
	})
}

func (c refreshCheckpoint) requiresFull(host, base, invocation string, highest uint64, ttl time.Duration) bool {
	return c.Version != 2 || c.Invocation != invocation || c.DC != host || !strings.EqualFold(c.NamingContext, base) ||
		highest < c.USN || c.LastFullAt.After(time.Now()) || time.Since(c.LastFullAt) >= ttl
}

func checkRefreshConnection(ctx context.Context, current func() bool) error {
	if err := ldapContextError(ctx); err != nil {
		return err
	}
	if !current() {
		return errors.New("obsolete refresh connection")
	}
	return nil
}

func (d *Domain) refreshCommitGuard(ctx context.Context, current func() bool, guards []func(func() error) error) func(func() error) error {
	return func(operation func() error) error {
		if err := checkRefreshConnection(ctx, current); err != nil {
			return err
		}
		if len(guards) > 0 {
			return guards[0](operation)
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if err := ldapContextError(ctx); err != nil {
			return err
		}
		return operation()
	}
}

type refreshScan struct {
	store        *persist.Store
	host, filter string
	base         *ldap.DN
	search       refreshSearch
	current      func() bool
	commit       func(func() error) error
	seen         map[string]bool
}

const (
	refreshPageSize          = 500
	refreshMaxPages          = 100
	refreshSearchTimeLimit   = 2
	refreshPruneBatchSize    = 128
	refreshCheckpointTTL     = 24 * time.Hour
	refreshCheckpointMaxKeys = 256
	refreshCheckpointMaxSize = 1 << 20
)

func (d *Domain) scanRefreshPages(ctx context.Context, scan refreshScan) error {
	paging := ldap.NewControlPaging(refreshPageSize)
	cookies := make(map[string]bool)
	for range refreshMaxPages {
		control, err := d.readRefreshPage(ctx, scan, paging, cookies)
		if err != nil {
			return err
		}
		if len(control.Cookie) == 0 {
			return nil
		}
		cookies[string(control.Cookie)] = true
		paging.SetCookie(append([]byte(nil), control.Cookie...))
	}
	return errors.New("refresh page budget exceeded")
}

func (d *Domain) readRefreshPage(ctx context.Context, scan refreshScan, paging *ldap.ControlPaging, cookies map[string]bool) (*ldap.ControlPaging, error) {
	if connectionErr := checkRefreshConnection(ctx, scan.current); connectionErr != nil {
		return nil, connectionErr
	}
	request := ldap.NewSearchRequest(d.baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, refreshSearchTimeLimit, false, scan.filter,
		refreshProjection(), []ldap.Control{paging, ldap.NewControlString("1.2.840.113556.1.4.417", true, "")})
	result, err := scan.search(ctx, request)
	if err != nil {
		return nil, withIdentityStoreContextCause(ctx, err)
	}
	if connectionErr := checkRefreshConnection(ctx, scan.current); connectionErr != nil {
		return nil, connectionErr
	}
	if result == nil {
		return nil, errors.New("missing refresh page")
	}
	if len(result.Entries) > refreshPageSize {
		return nil, errors.New("refresh page exceeds entry budget")
	}
	control, err := validateRefreshPage(result, cookies)
	if err != nil {
		return nil, err
	}
	if err := validateRefreshEntryScope(result.Entries, scan.base, d.dnsDomain); err != nil {
		return nil, err
	}
	if err := scan.commit(func() error { return d.applyRefreshPage(scan, result.Entries) }); err != nil {
		return nil, err
	}
	return control, nil
}

func (d *Domain) applyRefreshPage(scan refreshScan, entries []*ldap.Entry) error {
	var live []*ldap.Entry
	for _, entry := range entries {
		scan.seen[strings.ToLower(entry.DN)] = true
		if !strings.EqualFold(entry.GetAttributeValue("isDeleted"), "TRUE") {
			live = append(live, entry)
			continue
		}
		if err := d.deleteRefreshTombstone(scan.store, entry); err != nil {
			return err
		}
	}
	if err := d.cfg.CacheWriter.ForStore(scan.store).SaveProjectedEntries(scan.host, live, refreshProjection()); err != nil {
		return fmt.Errorf("store projected ldap refresh page: %w", err)
	}
	return nil
}

func (d *Domain) deleteRefreshTombstone(store *persist.Store, entry *ldap.Entry) error {
	guid := hex.EncodeToString(entry.GetRawAttributeValue(schema.AttrObjectGUID))
	dn, err := d.LDAPCacheState().FindDNFromStore(store, d.dnsDomain, "objectguid", guid, d.cfg.Metrics)
	if err != nil {
		return fmt.Errorf("resolve cached dn for refresh tombstone: %w", err)
	}
	writer := d.cfg.CacheWriter.ForStore(store)
	if dn != "" {
		if err := writer.DeleteRecord(dn); err != nil {
			return fmt.Errorf("delete previous cached dn for refresh tombstone: %w", err)
		}
	}
	if err := writer.DeleteRecord(entry.DN); err != nil {
		return fmt.Errorf("delete cached refresh tombstone: %w", err)
	}
	return nil
}

func (d *Domain) pruneRefreshCache(ctx context.Context, store *persist.Store, seen map[string]bool) error {
	writer := d.cfg.CacheWriter.ForStore(store)
	removed := make([]string, 0, refreshPruneBatchSize)
	collect := func(record ldapcache.ObjectRecord) error {
		if ldapcache.DomainForDN(record.DN) != d.dnsDomain || seen[strings.ToLower(record.DN)] {
			return nil
		}
		if !isRefreshObject(record.Attributes["objectclass"]) {
			return nil
		}
		removed = append(removed, record.DN)
		if len(removed) < cap(removed) {
			return nil
		}
		if err := writer.DeleteRecords(removed); err != nil {
			return withIdentityStoreContextCause(ctx, err)
		}
		if err := ldapContextError(ctx); err != nil {
			return err
		}
		removed = removed[:0]
		return nil
	}
	if err := d.LDAPCacheState().IterateObjectRecordsFromStoreContext(ctx, store, collect); err != nil {
		return fmt.Errorf("scan cache for objects missing from full refresh: %w", err)
	}
	if len(removed) > 0 {
		if err := writer.DeleteRecords(removed); err != nil {
			return fmt.Errorf("delete remaining cache objects missing from full refresh: %w", err)
		}
	}
	return nil
}

func isRefreshObject(classes []string) bool {
	return containsFold(classes, objectClassUser) || containsFold(classes, objectClassGroup)
}

func (d *Domain) saveRefreshCheckpoint(ctx context.Context, store *persist.Store, key string, checkpoint refreshCheckpoint, full bool) error {
	if err := ldapContextError(ctx); err != nil {
		return err
	}
	if full {
		checkpoint.LastFullAt = time.Now().UTC()
	}
	if err := store.SetCBORBounded(key, checkpointPrefix, checkpoint, time.Now().Add(refreshCheckpointTTL), refreshCheckpointMaxKeys, refreshCheckpointMaxSize); err != nil {
		store.ReportFailure(persist.DomainIndex, persist.Write, err)
		return fmt.Errorf("store completed ldap refresh checkpoint: %w", err)
	}
	d.lastUSN[checkpoint.DC] = checkpoint.USN
	return nil
}
