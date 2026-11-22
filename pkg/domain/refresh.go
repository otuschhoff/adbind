package domain

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/persist"
)

const checkpointPrefix = "ldap:checkpoint:v2:"

func (d *Domain) lastFullRefreshAt(host string) (time.Time, error) {
	store := persist.Global()
	if store == nil {
		return time.Time{}, fmt.Errorf("refresh requires durable cache persistence")
	}
	var checkpoint refreshCheckpoint
	found, err := store.GetJSON(checkpointPrefix+d.dnsDomain+":"+strings.ToLower(host)+":"+strings.ToLower(d.baseDN), &checkpoint)
	if err != nil {
		persist.ReportFailure(persist.DomainIndex, persist.Read, err)
		return time.Time{}, fmt.Errorf("read last full refresh checkpoint: %w", err)
	}
	if !found || checkpoint.Version != 2 || checkpoint.LastFullAt.IsZero() || checkpoint.LastFullAt.After(time.Now()) {
		return time.Time{}, fmt.Errorf("missing full refresh checkpoint")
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
	refreshSIDAttribute          = "objectSid"
	refreshGroupTypeAttribute    = "groupType"
	refreshDisplayNameAttribute  = "displayName"
	refreshHomeAttribute         = "homeDirectory"
	refreshUnixHomeAttribute     = "unixHomeDirectory"
	refreshShellAttribute        = "loginShell"
	refreshMemberAttribute       = "member"
	refreshPrimaryGroupAttribute = "primaryGroupID"
	refreshWhenChangedAttribute  = "whenChanged"
	refreshChangedUSNAttribute   = "uSNChanged"
	refreshCreatedUSNAttribute   = "uSNCreated"
)

func refreshProjection() []string {
	return []string{
		dnClassAttribute, "objectCategory", dnVerifyGUIDAttribute, refreshSIDAttribute, dnSAMAttribute,
		dnVerifyUIDAttribute, dnVerifyGIDAttribute, refreshGroupTypeAttribute, "cn", refreshDisplayNameAttribute,
		"gecos", refreshHomeAttribute, refreshUnixHomeAttribute, refreshShellAttribute,
		refreshMemberAttribute, "memberUid", "msSFU30MemberUid", "memberOf",
		refreshPrimaryGroupAttribute, "userAccountControl", refreshWhenChangedAttribute,
		refreshChangedUSNAttribute, refreshCreatedUSNAttribute, "isDeleted", "lastKnownParent",
	}
}

func (d *Domain) refreshDC(ctx context.Context, host string, client *ldapclient.ADClient) error {
	_, err, _ := d.refreshFlights.Do(ctx, host, func(work context.Context) (interface{}, error) {
		work, cancel := context.WithTimeout(work, 5*time.Second)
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
				return fmt.Errorf("obsolete refresh connection")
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
	refreshNamingContext = "defaultNamingContext"
	refreshHighestUSN    = "highestCommittedUSN"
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
		[]string{refreshHighestUSN, refreshNamingContext, refreshServiceName, refreshInvocationID}, nil,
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
	namingContext, err := refreshIdentityScalar(root, refreshNamingContext)
	if err != nil {
		return "", 0, fmt.Errorf("refresh root DSE: %w", err)
	}
	if !strings.EqualFold(namingContext, baseDN) {
		return "", 0, fmt.Errorf("naming context changed")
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
	commit := func(operation func() error) error {
		if contextErr := ldapContextError(ctx); contextErr != nil {
			return contextErr
		}
		if !current() {
			return fmt.Errorf("obsolete refresh connection")
		}
		if len(guards) > 0 {
			return guards[0](operation)
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if contextErr := ldapContextError(ctx); contextErr != nil {
			return contextErr
		}
		return operation()
	}
	store := persist.Global()
	if store == nil {
		return fmt.Errorf("refresh requires durable cache persistence")
	}
	key := checkpointPrefix + d.dnsDomain + ":" + strings.ToLower(host) + ":" + strings.ToLower(d.baseDN)
	var previous refreshCheckpoint
	found, err := store.GetJSON(key, &previous)
	if err != nil {
		persist.ReportFailure(persist.DomainIndex, persist.Read, err)
		return fmt.Errorf("read previous ldap refresh checkpoint: %w", err)
	}
	invocation, highest, err := readRefreshIdentity(ctx, search, d.baseDN)
	if err != nil {
		return err
	}
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return contextErr
	}
	if !current() {
		return fmt.Errorf("obsolete refresh connection")
	}
	full := !found || previous.Version != 2 || previous.Invocation != invocation || previous.DC != host || !strings.EqualFold(previous.NamingContext, d.baseDN) || highest < previous.USN || previous.LastFullAt.After(time.Now()) || time.Since(previous.LastFullAt) >= ldapcache.CurrentPolicy().TTL
	if !full && highest == previous.USN {
		return nil
	}
	minimum := previous.USN + 1
	if full {
		minimum = 0
	}
	filter := fmt.Sprintf("(&(|(objectClass=user)(objectClass=group)(isDeleted=TRUE))(uSNChanged>=%d)(uSNChanged<=%d))", minimum, highest)
	paging := ldap.NewControlPaging(500)
	seen := make(map[string]bool)
	cookies := make(map[string]bool)
	complete := false
	for page := 0; page < 100; page++ {
		if contextErr := ldapContextError(ctx); contextErr != nil {
			return contextErr
		}
		if !current() {
			return fmt.Errorf("obsolete refresh connection")
		}
		request := ldap.NewSearchRequest(d.baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 2, false, filter, refreshProjection(), []ldap.Control{paging, ldap.NewControlString("1.2.840.113556.1.4.417", true, "")})
		result, searchErr := search(ctx, request)
		if searchErr != nil {
			return withIdentityStoreContextCause(ctx, searchErr)
		}
		if contextErr := ldapContextError(ctx); contextErr != nil {
			return contextErr
		}
		if !current() {
			return fmt.Errorf("obsolete refresh connection")
		}
		if result == nil {
			return fmt.Errorf("missing refresh page")
		}
		if len(result.Entries) > 500 {
			return fmt.Errorf("refresh page exceeds entry budget")
		}
		control, validationErr := validateRefreshPage(result, cookies)
		if validationErr != nil {
			return validationErr
		}
		if validationErr := validateRefreshEntryScope(result.Entries, base, d.dnsDomain); validationErr != nil {
			return validationErr
		}
		if commitErr := commit(func() error {
			var live []*ldap.Entry
			for _, entry := range result.Entries {
				seen[strings.ToLower(entry.DN)] = true
				if strings.EqualFold(entry.GetAttributeValue("isDeleted"), "TRUE") {
					guid := hex.EncodeToString(entry.GetRawAttributeValue("objectGUID"))
					dn, lookupErr := ldapcache.FindDNWithError(d.dnsDomain, "objectguid", guid)
					if lookupErr != nil {
						return fmt.Errorf("resolve cached dn for refresh tombstone: %w", lookupErr)
					}
					if dn != "" {
						if deleteErr := ldapcache.DeleteRecord(dn); deleteErr != nil {
							return fmt.Errorf("delete previous cached dn for refresh tombstone: %w", deleteErr)
						}
					}
					if deleteErr := ldapcache.DeleteRecord(entry.DN); deleteErr != nil {
						return fmt.Errorf("delete cached refresh tombstone: %w", deleteErr)
					}
				} else {
					live = append(live, entry)
				}
			}
			if saveErr := ldapcache.SaveProjectedEntries(host, live, refreshProjection()); saveErr != nil {
				return fmt.Errorf("store projected ldap refresh page: %w", saveErr)
			}
			return nil
		}); commitErr != nil {
			return commitErr
		}
		if len(control.Cookie) == 0 {
			complete = true
			break
		}
		cookies[string(control.Cookie)] = true
		paging.SetCookie(append([]byte(nil), control.Cookie...))
	}
	if !complete {
		return fmt.Errorf("refresh page budget exceeded")
	}
	if contextErr := ldapContextError(ctx); contextErr != nil {
		return contextErr
	}
	if !current() {
		return fmt.Errorf("obsolete refresh connection")
	}
	verified, committed, err := readRefreshIdentity(ctx, search, d.baseDN)
	if err != nil {
		return err
	}
	if verified != invocation || committed < highest {
		return fmt.Errorf("DC identity changed during refresh")
	}
	if err := commit(func() error {
		if full {
			removed := make([]string, 0, 128)
			if err := ldapcache.IterateObjectRecordsFromStoreContext(ctx, store, func(record ldapcache.ObjectRecord) error {
				if ldapcache.DomainForDN(record.DN) != d.dnsDomain || seen[strings.ToLower(record.DN)] {
					return nil
				}
				if !containsFold(record.Attributes["objectclass"], "user") && !containsFold(record.Attributes["objectclass"], "group") {
					return nil
				}
				removed = append(removed, record.DN)
				if len(removed) == cap(removed) {
					if err := ldapcache.DeleteRecords(removed); err != nil {
						return withIdentityStoreContextCause(ctx, err)
					}
					if err := ldapContextError(ctx); err != nil {
						return err
					}
					removed = removed[:0]
				}
				return nil
			}); err != nil {
				return fmt.Errorf("scan cache for objects missing from full refresh: %w", err)
			}
			if len(removed) > 0 {
				if err := ldapcache.DeleteRecords(removed); err != nil {
					return fmt.Errorf("delete remaining cache objects missing from full refresh: %w", err)
				}
			}
		}
		if err := ldapContextError(ctx); err != nil {
			return err
		}
		lastFullAt := previous.LastFullAt
		if full {
			lastFullAt = time.Now().UTC()
		}
		checkpoint := refreshCheckpoint{2, host, d.baseDN, invocation, highest, lastFullAt}
		if err := store.SetJSONBounded(key, checkpointPrefix, checkpoint, time.Now().Add(24*time.Hour), 256, 1<<20); err != nil {
			persist.ReportFailure(persist.DomainIndex, persist.Write, err)
			return fmt.Errorf("store completed ldap refresh checkpoint: %w", err)
		}
		d.lastUSN[host] = highest
		return nil
	}); err != nil {
		return err
	}
	d.rebuildIndexesFromCache()
	return nil
}
