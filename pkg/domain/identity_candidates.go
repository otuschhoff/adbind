package domain

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
)

const (
	// Map/slice/string headers and spare map capacity; payload is additional.
	identityCandidateOverhead = 192
	// Match the existing LDAP secondary-index fraction of the cache byte policy.
	identityCandidateBudgetShare = 4
)

type identityKey struct {
	class, attribute, value string
}

type identitySnapshot struct {
	store                   *persist.Store
	revision, queryRevision uint64
	expires                 time.Time
	keys                    map[identityKey][]string
	records, bytes          int
	overBudget              bool
}

type identityCandidates struct {
	mu       sync.Mutex
	snapshot *identitySnapshot
	building chan struct{}
	builds   uint64
	hits     uint64
	fallback uint64
}

// IdentityCapacityStats contains bounded owner diagnostics, never account labels.
type IdentityCapacityStats struct {
	Records, Keys, AccountedBytes int
	Builds, Hits, ScanFallbacks   uint64
}

// IdentityCapacity returns identity-index sizes for the current valid snapshot
// and cumulative build, hit, and scan-fallback counters.
func (d *Domain) IdentityCapacity() IdentityCapacityStats {
	c := &d.identities
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.snapshot.valid(d.identityStore(), d.LDAPCacheState(), time.Now()) {
		c.snapshot = nil
	}
	stats := IdentityCapacityStats{Builds: c.builds, Hits: c.hits, ScanFallbacks: c.fallback}
	if s := c.snapshot; s != nil {
		stats.Records, stats.Keys, stats.AccountedBytes = s.records, len(s.keys), s.bytes
	}
	return stats
}

// LDAPCacheState returns the cache policy and revision shared with LDAP writers.
func (d *domainState) LDAPCacheState() *ldapcache.State {
	return d.cfg.CacheWriter.State
}

func (d *domainState) identityStore() *persist.Store {
	if d != nil && d.idx != nil && d.idx.store != nil {
		return d.idx.store
	}
	if d == nil {
		return nil
	}
	return d.LDAPCacheState().ActiveStore()
}

func identityChanged() error {
	return &ldapattr.MappingError{Attribute: "cached identity revision", Kind: errors.Join(ldapattr.ErrIdentityChanged, ldapattr.ErrInvalidMapping)}
}

func (s *identitySnapshot) valid(store *persist.Store, state *ldapcache.State, now time.Time) bool {
	return s != nil && s.store == store && s.revision%2 == 0 &&
		s.revision == store.Revision() && s.queryRevision == state.QueryRevision() &&
		now.Before(s.expires)
}

// recordFallback is called with the cache lock held when a snapshot is used.
func (c *identityCandidates) recordFallback(s *identitySnapshot) {
	if s != nil && s.overBudget {
		c.fallback++
	}
}

func identityValue(attribute, value string) string {
	if attribute == attrKeySAMAccountName {
		value = strings.TrimSpace(value)
	}
	if attribute == attrKeyUIDNumber || attribute == attrKeyGIDNumber {
		id, err := ldapattr.ParsePOSIXID(value, attribute)
		if err == nil {
			return strconv.FormatUint(uint64(id), 10)
		}
		return ""
	}
	return ldapcache.EqualFoldKey(value)
}

func (d *Domain) buildIdentitySnapshot(ctx context.Context, store *persist.Store) (*identitySnapshot, error) {
	state := d.LDAPCacheState()
	policy := state.CurrentPolicy()
	s := &identitySnapshot{
		store: store, revision: store.Revision(), queryRevision: state.QueryRevision(),
		expires: time.Now().Add(policy.TTL), keys: make(map[identityKey][]string),
	}
	if s.revision%2 != 0 {
		return nil, identityChanged()
	}
	err := d.WithContext(ctx).iterateCachedObjects(func(record ldapcache.ObjectRecord) error {
		s.indexRecord(record, policy)
		return nil
	})
	if err != nil {
		return nil, withIdentityStoreContextCause(ctx, err)
	}
	if s.overBudget {
		s.records = 0
	}
	if !s.valid(d.identityStore(), d.LDAPCacheState(), time.Now()) {
		return nil, identityChanged()
	}
	return s, nil
}

func (s *identitySnapshot) indexRecord(record ldapcache.ObjectRecord, policy ldapcache.Policy) {
	s.records++
	if record.ExpiresAt.Before(s.expires) {
		s.expires = record.ExpiresAt
	}
	for _, expiry := range record.AttributeExpiry {
		if expiry.Before(s.expires) {
			s.expires = expiry
		}
	}
	if s.overBudget || s.records > policy.MaxEntries {
		s.keys, s.bytes, s.overBudget = nil, 0, true
		return
	}
	seen := make(map[identityKey]bool)
	for _, class := range []string{objectClassUser, objectClassGroup} {
		if containsFold(record.Attributes["objectclass"], class) && !s.indexIdentityClass(record, class, policy, seen) {
			return
		}
	}
}

func (s *identitySnapshot) indexIdentityClass(record ldapcache.ObjectRecord, class string, policy ldapcache.Policy, seen map[identityKey]bool) bool {
	for _, attribute := range []string{attrKeySAMAccountName, attrKeyUIDNumber, attrKeyGIDNumber, attrKeyObjectSID} {
		for _, raw := range record.Attributes[attribute] {
			value := identityValue(attribute, raw)
			key := identityKey{class, attribute, value}
			if value == "" || seen[key] {
				continue
			}
			seen[key] = true
			// Conservative accounting includes map/slice/string ownership.
			s.bytes += identityCandidateOverhead + len(value) + len(record.DN)
			if s.bytes > policy.MaxBytes/identityCandidateBudgetShare {
				s.keys, s.bytes, s.overBudget = nil, 0, true
				return false
			}
			s.keys[key] = append(s.keys[key], record.DN)
		}
	}
	return true
}

func (d *Domain) identitySnapshot(ctx context.Context) (*identitySnapshot, error) {
	c := &d.identities
	for {
		if err := ldapContextError(ctx); err != nil {
			return nil, err
		}
		store := d.identityStore()
		c.mu.Lock()
		if err := ldapContextError(ctx); err != nil {
			c.mu.Unlock()
			return nil, err
		}
		if s := c.snapshot; s != nil && s.valid(store, d.LDAPCacheState(), time.Now()) {
			c.hits++
			c.recordFallback(s)
			c.mu.Unlock()
			return s, nil
		}
		c.snapshot = nil
		if waiting := c.building; waiting != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ldapContextError(ctx)
			case <-waiting:
				continue
			}
		}
		c.building = make(chan struct{})
		c.mu.Unlock()
		return d.buildAndPublishIdentitySnapshot(ctx, store)
	}
}

func (d *Domain) buildAndPublishIdentitySnapshot(ctx context.Context, store *persist.Store) (*identitySnapshot, error) {
	s, err := d.buildIdentitySnapshot(ctx, store)
	c := &d.identities
	c.mu.Lock()
	c.builds++
	if err == nil {
		err = ldapContextError(ctx)
	}
	if err == nil && s == nil {
		err = identityChanged()
	}
	if err == nil {
		c.snapshot = s
		c.recordFallback(s)
	}
	close(c.building)
	c.building = nil
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Persistence reports the standard context status. Add the custom cause only
// when the returned error reports that status, not on independent failures.
func withIdentityStoreContextCause(ctx context.Context, err error) error {
	if errors.Is(err, ctx.Err()) {
		if cause := context.Cause(ctx); !errors.Is(err, cause) {
			return errors.Join(err, cause)
		}
	}
	return err
}

func (d *Domain) indexedIdentityEntries(class, attribute, value string) ([]*ldap.Entry, bool, error) {
	attribute = strings.ToLower(attribute)
	if class != objectClassUser && class != objectClassGroup {
		return nil, false, nil
	}
	switch attribute {
	case attrKeySAMAccountName, attrKeyUIDNumber, attrKeyGIDNumber, attrKeyObjectSID:
	default:
		return nil, false, nil
	}
	ctx := d.queryContext()
	s, err := d.identitySnapshot(ctx)
	if err != nil {
		return nil, true, err
	}
	if s == nil {
		return nil, true, identityChanged()
	}
	if s.overBudget {
		return nil, false, nil
	}
	var entries []*ldap.Entry
	key := identityKey{class, attribute, identityValue(attribute, value)}
	for _, dn := range s.keys[key] {
		record, found, err := d.LDAPCacheState().LoadObjectRecordByDNFromStoreContext(ctx, s.store, dn, d.cfg.Metrics)
		if err != nil {
			return nil, true, withIdentityStoreContextCause(ctx, err)
		}
		if found && matchesIdentityKey(record, key) {
			entries = append(entries, recordToEntry(record))
		}

	}
	if !s.valid(d.identityStore(), d.LDAPCacheState(), time.Now()) {
		return nil, true, identityChanged()
	}
	if err := ldapContextError(ctx); err != nil {
		return nil, true, err
	}
	return entries, true, nil
}

func matchesIdentityKey(record ldapcache.ObjectRecord, key identityKey) bool {
	if !containsFold(record.Attributes["objectclass"], key.class) {
		return false
	}
	for _, raw := range record.Attributes[key.attribute] {
		if identityValue(key.attribute, raw) == key.value {
			return true
		}
	}
	return false
}
