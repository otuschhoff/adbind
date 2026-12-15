package domain

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/ldap/v3"
)

// AuthenticateUser checks credentials with at most one LDAP authentication
// attempt. It does not retry on another controller after that attempt.
func (d *Domain) AuthenticateUser(username, password string) error {
	return d.authenticateLDAPOnce(d.queryContext(), func(ctx context.Context, client *ldapclient.ADClient) error {
		return client.AuthenticateUserContext(ctx, username, password)
	})
}

func (d *Domain) authenticateLDAPOnce(ctx context.Context, fn func(context.Context, *ldapclient.ADClient) error) error {
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	select {
	case <-d.stopCh:
		return ErrStopped
	default:
	}
	if d.lifecycleCtx != nil {
		stop := context.AfterFunc(d.lifecycleCtx, cancel)
		defer stop()
	}
	if err := ldapContextError(ctx); err != nil {
		return err
	}
	clients := d.orderedLDAPClients()
	if len(clients) == 0 {
		d.recoverLDAPContext(ctx)
		clients = d.orderedLDAPClients()
	}
	for _, candidate := range clients {
		if err := ldapContextError(ctx); err != nil {
			return err
		}
		attempt, release := d.reserveLDAPAttempt(candidate)
		if release == nil {
			continue
		}
		if err := ldapContextError(ctx); err != nil {
			d.router.FinishAttempt(attempt, context.Canceled)
			release()
			return err
		}
		err := fn(ctx, candidate.client)
		release()
		feedback := err
		d.mu.RLock()
		current := d.dcClients[candidate.fqdn] == candidate.client
		d.mu.RUnlock()
		if ctx.Err() != nil || !current {
			feedback = context.Canceled
		}
		d.router.FinishAttempt(attempt, feedback)
		return err
	}
	if err := ldapContextError(ctx); err != nil {
		return err
	}
	return &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)}
}

// GetUserByUID finds a user by explicit uidNumber, checking the cache before LDAP.
func (d *Domain) GetUserByUID(uid uint32) (*ldapattr.UserInfo, error) {
	user, _, err := d.GetUserByUIDTimed(uid)
	return user, err
}

// GetGroupByGID finds a group by explicit gidNumber, checking the cache before LDAP.
func (d *Domain) GetGroupByGID(gid uint32) (*ldapattr.GroupInfo, error) {
	group, _, err := d.GetGroupByGIDTimed(gid)
	return group, err
}

// GetUserGroups resolves a user's group memberships to POSIX GIDs, preferring
// cached membership data when available.
func (d *Domain) GetUserGroups(username string) ([]uint32, error) {
	gids, _, err := d.GetUserGroupsTimed(username)
	return gids, err
}

func isSecurityEnabledGroupType(raw string) bool { return ldapattr.IsSecurityEnabledGroupType(raw) }

// GetUserBySID canonicalizes the SID and looks up the user in the cache before LDAP.
func (d *Domain) GetUserBySID(sid string) (*ldapattr.UserInfo, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return nil, fmt.Errorf("validate user lookup SID: %w", err)
	}
	if user, found, err := d.cachedUser(schema.AttrObjectSID, canonical); found || err != nil {
		return user, err
	}
	read, readErr := withLDAPFailoverTimed(d, "user SID lookup", canonical, func(client *ldapclient.ADClient) (*ldapattr.UserInfo, error) {
		return client.GetUserBySID(canonical)
	})
	return read.value, readErr
}

// GetUserSIDsBySID queries LDAP for the user SID and its token group SIDs.
func (d *Domain) GetUserSIDsBySID(sid string) ([]string, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return nil, fmt.Errorf("validate membership lookup SID: %w", err)
	}
	read, err := withLDAPFailoverTimed(d, "user SID expansion", canonical, func(client *ldapclient.ADClient) ([]string, error) {
		return client.GetUserSIDsBySID(canonical)
	})
	return read.value, err
}

// GetUserAliasSIDsBySID queries LDAP for only the user's alias group memberships.
func (d *Domain) GetUserAliasSIDsBySID(sid string) ([]string, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return nil, fmt.Errorf("validate alias lookup SID: %w", err)
	}
	read, err := withLDAPFailoverTimed(d, "user alias SID expansion", canonical, func(client *ldapclient.ADClient) ([]string, error) {
		return client.GetUserAliasSIDsBySID(canonical)
	})
	return read.value, err
}

// GetComputerSID resolves a computer's SID by account name or DNS hostname.
// A trailing dollar sign on the supplied account name is optional.
func (d *Domain) GetComputerSID(hostname string) (string, error) {
	if err := ldapContextError(d.queryContext()); err != nil {
		return "", err
	}
	host := strings.TrimSuffix(strings.TrimSpace(hostname), "$")
	if host == "" {
		return "", &ldapattr.MappingError{Attribute: schema.AttrSAMAccountName, Kind: ldapattr.ErrInvalidMapping}
	}
	check := d.QueryFence()
	entries, err := d.cachedComputerCandidates(host)
	if err != nil {
		return "", fmt.Errorf("cached computer SID: %w", withIdentityStoreContextCause(d.queryContext(), err))
	}
	if len(entries) == 0 {
		read, readErr := withLDAPFailoverTimed(d, "computer SID lookup", host, func(client *ldapclient.ADClient) (string, error) {
			return client.GetComputerSID(hostname)
		})
		return read.value, readErr
	}
	entry, err := ldapattr.SingleEntry(entries, schema.AttrSAMAccountName)
	if err != nil {
		return "", fmt.Errorf("select cached computer account: %w", err)
	}
	sid, err := ldapattr.EntrySID(entry)
	if err != nil {
		return "", fmt.Errorf("decode cached computer SID: %w", err)
	}
	if err := check(); err != nil {
		return "", err
	}
	return sid, nil
}

func (d *Domain) cachedComputerCandidates(host string) ([]*ldap.Entry, error) {
	var entries []*ldap.Entry
	err := d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
		if !containsFold(rec.Attributes["objectclass"], "computer") {
			return nil
		}
		matched := false
		for _, sam := range rec.Attributes[attrKeySAMAccountName] {
			matched = matched || strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(sam), "$"), host)
		}
		for _, dns := range rec.Attributes["dnshostname"] {
			matched = matched || strings.EqualFold(strings.TrimSpace(dns), host)
		}
		if !matched {
			return nil
		}
		for _, attribute := range []string{attrKeySAMAccountName, "dnshostname"} {
			if len(rec.Attributes[attribute]) > 1 {
				return &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrAmbiguousMapping}
			}
		}
		entries = append(entries, recordToEntry(rec))
		return nil
	})
	return entries, err
}

// Metadata identity does not require POSIX attributes, but does require a
// unique name/SID pair across both account classes. Hints are not authority.
func (d *Domain) cachedAccount(attribute, value string) (*ldap.Entry, bool, error) {
	check := d.QueryFence()
	entries, err := d.cachedAccountCandidates(attribute, value)
	if err != nil || len(entries) == 0 {
		return nil, false, err
	}
	entry, err := ldapattr.SingleEntry(entries, attribute)
	if err != nil {
		return nil, true, fmt.Errorf("select cached account: %w", err)
	}
	name, err := ldapattr.SingleAttribute(entry, schema.AttrSAMAccountName)
	if err != nil || strings.TrimSpace(name) == "" {
		if err == nil {
			err = &ldapattr.MappingError{Attribute: schema.AttrSAMAccountName, Kind: ldapattr.ErrInvalidMapping}
		}
		return nil, true, err
	}
	sid, err := ldapattr.EntrySID(entry)
	if err != nil {
		return nil, true, fmt.Errorf("decode cached account SID: %w", err)
	}
	reverseAttribute, reverseValue := schema.AttrObjectSID, sid
	if attribute == schema.AttrObjectSID {
		reverseAttribute, reverseValue = schema.AttrSAMAccountName, name
	}
	reverseEntries, err := d.cachedAccountCandidates(reverseAttribute, reverseValue)
	if err != nil {
		return nil, true, err
	}
	reverse, err := ldapattr.SingleEntry(reverseEntries, reverseAttribute)
	if err == nil {
		err = ldapattr.SameIdentity(entry, reverse, reverseAttribute)
	}
	if err != nil {
		return nil, true, fmt.Errorf("verify reverse account mapping: %w", err)
	}
	if err := check(); err != nil {
		return nil, true, err
	}
	return entry, true, nil
}

func (d *Domain) cachedAccountCandidates(attribute, value string) ([]*ldap.Entry, error) {
	var entries []*ldap.Entry
	for _, class := range []string{objectClassUser, objectClassGroup} {
		found, err := d.cachedIdentityEntries(class, attribute, value)
		if err != nil {
			return nil, err
		}
		entries = append(entries, found...)
	}
	return entries, nil
}

type accountResult struct {
	value string
	kind  int
}

func accountKind(entry *ldap.Entry) int {
	if containsFold(entry.GetEqualFoldAttributeValues(attrObjectClass), objectClassGroup) {
		return 2
	}
	return 1
}

// LookupSID resolves a SID to its account name and account kind, checking the
// cache before LDAP.
func (d *Domain) LookupSID(sid string) (string, int, error) {
	if err := ldapContextError(d.queryContext()); err != nil {
		return "", 0, err
	}
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return "", 0, fmt.Errorf("validate SID for account name lookup: %w", err)
	}
	if entry, found, cacheErr := d.cachedAccount(schema.AttrObjectSID, canonical); cacheErr != nil {
		return "", 0, cacheErr
	} else if found {
		return strings.TrimSpace(entry.GetEqualFoldAttributeValue(schema.AttrSAMAccountName)), accountKind(entry), nil
	}
	read, err := withLDAPFailoverTimed(d, "SID metadata lookup", canonical, func(client *ldapclient.ADClient) (accountResult, error) {
		name, kind, lookupErr := client.LookupSID(canonical)
		if lookupErr != nil {
			return accountResult{name, kind}, fmt.Errorf("read account name and kind from LDAP: %w", lookupErr)
		}
		return accountResult{name, kind}, nil
	})
	result := read.value
	return result.value, result.kind, err
}

// LookupName resolves a sAMAccountName to its SID and account kind, checking
// the cache before LDAP.
func (d *Domain) LookupName(name string) (string, int, error) {
	if err := ldapContextError(d.queryContext()); err != nil {
		return "", 0, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", 0, &ldapattr.MappingError{Attribute: schema.AttrSAMAccountName, Kind: ldapattr.ErrInvalidMapping}
	}
	if entry, found, err := d.cachedAccount(schema.AttrSAMAccountName, name); err != nil {
		return "", 0, err
	} else if found {
		sid, err := ldapattr.EntrySID(entry)
		return sid, accountKind(entry), err
	}
	read, err := withLDAPFailoverTimed(d, "name metadata lookup", name, func(client *ldapclient.ADClient) (accountResult, error) {
		sid, kind, err := client.LookupName(name)
		if err != nil {
			return accountResult{sid, kind}, fmt.Errorf("read account SID and kind from LDAP: %w", err)
		}
		return accountResult{sid, kind}, nil
	})
	result := read.value
	return result.value, result.kind, err
}

func recordSIDString(rec ldapcache.ObjectRecord) string {
	raw := strings.TrimSpace(firstNonEmpty(rec.Attributes[attrKeyObjectSID]))
	if sid, err := ldapattr.CanonicalSID(raw); err == nil && strings.HasPrefix(raw, "S-") {
		return sid
	}
	return ""
}

// SIDToUID resolves a user SID to its explicit uidNumber; it does not derive a UID from the SID.
func (d *Domain) SIDToUID(sid string) (uint32, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return 0, fmt.Errorf("validate SID for UID mapping: %w", err)
	}
	entry, found, err := d.cachedMappedEntry(objectClassUser, schema.AttrObjectSID, canonical)
	if err != nil {
		return 0, err
	}
	if found {
		uid, err := ldapattr.POSIXID(entry, attrUIDNumber)
		if err != nil {
			return uid, fmt.Errorf("decode UID from cached SID mapping: %w", err)
		}
		return uid, nil
	}
	read, readErr := withLDAPFailoverTimed(d, "SID UID lookup", canonical, func(client *ldapclient.ADClient) (uint32, error) {
		return client.SIDToUID(canonical)
	})
	return read.value, readErr
}

// SIDToGID resolves a group SID to its explicit gidNumber; it does not derive a GID from the SID.
func (d *Domain) SIDToGID(sid string) (uint32, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return 0, fmt.Errorf("validate SID for GID mapping: %w", err)
	}
	entry, found, err := d.cachedMappedEntry(objectClassGroup, schema.AttrObjectSID, canonical)
	if err != nil {
		return 0, err
	}
	if found {
		gid, err := ldapattr.POSIXID(entry, attrGIDNumber)
		if err != nil {
			return gid, fmt.Errorf("decode GID from cached SID mapping: %w", err)
		}
		return gid, nil
	}
	read, readErr := withLDAPFailoverTimed(d, "SID GID lookup", canonical, func(client *ldapclient.ADClient) (uint32, error) {
		return client.SIDToGID(canonical)
	})
	return read.value, readErr
}

// UIDToSID resolves a valid POSIX UID to the SID of the user with that uidNumber.
func (d *Domain) UIDToSID(uid uint32) (string, error) {
	if err := ldapattr.ValidatePOSIXID(uid, attrUIDNumber); err != nil {
		return "", fmt.Errorf("validate UID for SID mapping: %w", err)
	}
	entry, found, err := d.cachedMappedEntry(objectClassUser, attrUIDNumber, strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", err
	}
	if found {
		sid, err := ldapattr.EntrySID(entry)
		if err != nil {
			return sid, fmt.Errorf("decode SID from cached UID mapping: %w", err)
		}
		return sid, nil
	}
	read, readErr := withLDAPFailoverTimed(d, "UID SID lookup", strconv.FormatUint(uint64(uid), 10), func(client *ldapclient.ADClient) (string, error) {
		return client.UIDToSID(uid)
	})
	return read.value, readErr
}

// GIDToSID resolves a valid POSIX GID to the SID of the group with that gidNumber.
func (d *Domain) GIDToSID(gid uint32) (string, error) {
	if err := ldapattr.ValidatePOSIXID(gid, attrGIDNumber); err != nil {
		return "", fmt.Errorf("validate GID for SID mapping: %w", err)
	}
	entry, found, err := d.cachedMappedEntry(objectClassGroup, attrGIDNumber, strconv.FormatUint(uint64(gid), 10))
	if err != nil {
		return "", err
	}
	if found {
		sid, err := ldapattr.EntrySID(entry)
		if err != nil {
			return sid, fmt.Errorf("decode SID from cached GID mapping: %w", err)
		}
		return sid, nil
	}
	read, readErr := withLDAPFailoverTimed(d, "GID SID lookup", strconv.FormatUint(uint64(gid), 10), func(client *ldapclient.ADClient) (string, error) {
		return client.GIDToSID(gid)
	})
	return read.value, readErr
}
