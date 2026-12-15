package domain

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/internal/domainname"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/ldap/v3"
)

const (
	// Map/slice/string headers and spare map capacity; payload is additional.
	identityCandidateOverhead = 192
	// Match the existing LDAP secondary-index fraction of the cache byte policy.
	identityCandidateBudgetShare = 4
	identityDNSlabChunk          = 1024
	identityInitialMapHintCap    = 1024
)

type identityKey struct {
	class, attribute, value string
}

type identitySnapshot struct {
	store                   *persist.Store
	revision, queryRevision uint64
	expires                 time.Time
	keys                    map[identityKey][]string
	dnSlab                  []string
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
		if err != nil {
			return ""
		}
		if isCanonicalPositiveDecimal(value) {
			return value
		}
		return strconv.FormatUint(uint64(id), 10)
	}
	return ldapcache.EqualFoldKey(value)
}

func isCanonicalPositiveDecimal(s string) bool {
	if s == "" || s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (d *Domain) buildIdentitySnapshot(ctx context.Context, store *persist.Store) (*identitySnapshot, error) {
	state := d.LDAPCacheState()
	policy := state.CurrentPolicy()
	initialHint := 0
	if policy.MaxEntries > 0 {
		initialHint = min(policy.MaxEntries, identityInitialMapHintCap) * 3
	}
	s := &identitySnapshot{
		store: store, revision: store.Revision(), queryRevision: state.QueryRevision(),
		expires: time.Now().Add(policy.TTL), keys: make(map[identityKey][]string, initialHint),
	}
	if s.revision%2 != 0 {
		return nil, identityChanged()
	}
	var err error
	if domainname.Normalize(d.dnsDomain) == d.dnsDomain {
		err = state.IterateDomainIdentityRecordsContext(ctx, store, d.dnsDomain, func(record ldapcache.IdentityRecord) error {
			s.indexIdentityRecord(record, policy)
			return nil
		})
	} else {
		err = d.WithContext(ctx).iterateCachedObjects(func(record ldapcache.ObjectRecord) error {
			s.indexRecord(record, policy)
			return nil
		})
	}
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
	if !s.beginRecord(record.ExpiresAt, record.AttributeExpiry, policy) {
		return
	}
	classes := record.Attributes["objectclass"]
	for _, class := range []string{objectClassUser, objectClassGroup} {
		if containsFold(classes, class) && !s.indexIdentityClass(record.DN, record.Attributes, class, policy) {
			return
		}
	}
}

func (s *identitySnapshot) indexIdentityRecord(record ldapcache.IdentityRecord, policy ldapcache.Policy) {
	if !s.beginIdentityRecord(record.MinExpiry(), policy) {
		return
	}
	classes := record.ObjectClass()
	for _, class := range []string{objectClassUser, objectClassGroup} {
		if containsFold(classes, class) && !s.indexIdentityRecordClass(&record, class, policy) {
			return
		}
	}
}

func (s *identitySnapshot) beginIdentityRecord(minExpiry time.Time, policy ldapcache.Policy) bool {
	s.records++
	if minExpiry.Before(s.expires) {
		s.expires = minExpiry
	}
	if s.overBudget || s.records > policy.MaxEntries {
		s.keys, s.dnSlab, s.bytes, s.overBudget = nil, nil, 0, true
		return false
	}
	return true
}

func (s *identitySnapshot) indexIdentityRecordClass(record *ldapcache.IdentityRecord, class string, policy ldapcache.Policy) bool {
	return s.indexAttributeValues(record.DN, class, attrKeySAMAccountName, record.SAMAccountName(), policy) &&
		s.indexAttributeValues(record.DN, class, attrKeyUIDNumber, record.UIDNumber(), policy) &&
		s.indexAttributeValues(record.DN, class, attrKeyGIDNumber, record.GIDNumber(), policy) &&
		s.indexAttributeValues(record.DN, class, attrKeyObjectSID, record.ObjectSID(), policy)
}

func (s *identitySnapshot) beginRecord(expiresAt time.Time, attrExpiry map[string]time.Time, policy ldapcache.Policy) bool {
	s.records++
	if expiresAt.Before(s.expires) {
		s.expires = expiresAt
	}
	for _, expiry := range attrExpiry {
		if expiry.Before(s.expires) {
			s.expires = expiry
		}
	}
	if s.overBudget || s.records > policy.MaxEntries {
		s.keys, s.dnSlab, s.bytes, s.overBudget = nil, nil, 0, true
		return false
	}
	return true
}

func (s *identitySnapshot) indexIdentityClass(dn string, attrs map[string][]string, class string, policy ldapcache.Policy) bool {
	for _, attribute := range []string{attrKeySAMAccountName, attrKeyUIDNumber, attrKeyGIDNumber, attrKeyObjectSID} {
		if !s.indexAttributeValues(dn, class, attribute, attrs[attribute], policy) {
			return false
		}
	}
	return true
}

func (s *identitySnapshot) indexAttributeValues(dn, class, attribute string, raws []string, policy ldapcache.Policy) bool {
	if len(raws) == 0 {
		return true
	}
	if len(raws) == 1 {
		return s.addIdentityKey(dn, class, attribute, identityValue(attribute, raws[0]), policy)
	}
	var seenBuf [4]string
	seen := seenBuf[:0]
	for _, raw := range raws {
		value := identityValue(attribute, raw)
		if value == "" || slices.Contains(seen, value) {
			continue
		}
		seen = append(seen, value)
		if !s.addIdentityKey(dn, class, attribute, value, policy) {
			return false
		}
	}
	return true
}

func (s *identitySnapshot) addIdentityKey(dn, class, attribute, value string, policy ldapcache.Policy) bool {
	if value == "" {
		return true
	}
	key := identityKey{class, attribute, value}
	// Conservative accounting includes map/slice/string ownership.
	s.bytes += identityCandidateOverhead + len(value) + len(dn)
	if s.bytes > policy.MaxBytes/identityCandidateBudgetShare {
		s.keys, s.dnSlab, s.bytes, s.overBudget = nil, nil, 0, true
		return false
	}
	if existing := s.keys[key]; len(existing) == 0 {
		idx := len(s.dnSlab)
		if idx == cap(s.dnSlab) {
			s.dnSlab = make([]string, 0, identityDNSlabChunk)
			idx = 0
		}
		s.dnSlab = append(s.dnSlab, dn)
		s.keys[key] = s.dnSlab[idx : idx+1 : idx+1]
		return true
	}
	s.keys[key] = append(s.keys[key], dn)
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
