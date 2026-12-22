package ldapproxy

import (
	"bytes"
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/ldap/v3"
)

type credentialToken struct {
	key [32]byte
	id  uint64
}

type credentialRecord struct {
	lru                     *list.Element
	token                   credentialToken
	identity, dn, pool      string
	aliases                 [][32]byte
	password                []byte
	verifier                [32]byte
	retained, passwordUntil time.Time
	live, fresh, absolute   time.Time
	bytes                   int64
}

// CredentialStats summarizes bounded password and authorization cache state.
type CredentialStats struct {
	Entries                                                                                int
	Bytes                                                                                  int64
	Passwords                                                                              int
	PasswordBytes                                                                          int64
	PasswordExpired                                                                        uint64
	Live, Fresh, Outage, Misses, Expired, Evicted, Rejected, Invalidated, Unsafe, Upgrades uint64
}

type credentialStore struct {
	mu             sync.Mutex
	policy         config.EffectivePasswordCache
	now            func() time.Time
	generation     string
	records        map[[32]byte]*credentialRecord
	aliases        map[[32]byte][32]byte
	lru            list.List
	revision       uint64
	next           uint64
	stats          CredentialStats
	closed         bool
	expiry         *time.Timer
	expiryRevision uint64
	expiryAt       time.Time
	verifierKey    [32]byte
}

const (
	credentialMetadataCharge   = 576
	credentialAliasCharge      = 64
	credentialPasswordTTL      = 5 * time.Minute
	maxCredentialPasswordBytes = 65536

	defaultPasswordFreshTTL    = time.Minute
	defaultPasswordAbsoluteTTL = time.Hour
	defaultPasswordVerifierTTL = 8 * time.Hour
	defaultPasswordMaxEntries  = 1000
	defaultPasswordMaxBytes    = 4 << 20

	uacAccountDisable = 0x0002
	uacLockout        = 0x0010
)

type credentialMatch struct {
	token              credentialToken
	identity, dn, pool string
	absolute           time.Time
	fresh              bool
}

func normalizePasswordPolicy(policy config.EffectivePasswordCache) (config.EffectivePasswordCache, error) {
	// A wholly omitted direct-library policy receives the documented defaults;
	// explicit zero fresh TTL remains the way to disable fast confirmations.
	if policy.FreshTTL == 0 && policy.AbsoluteTTL == 0 && policy.VerifierTTL == 0 && policy.MaxEntries == 0 && policy.MaxBytes == 0 {
		policy.FreshTTL = defaultPasswordFreshTTL
	}
	if policy.AbsoluteTTL == 0 {
		policy.AbsoluteTTL = defaultPasswordAbsoluteTTL
	}
	if policy.VerifierTTL == 0 {
		policy.VerifierTTL = defaultPasswordVerifierTTL
	}
	if policy.MaxEntries == 0 {
		policy.MaxEntries = defaultPasswordMaxEntries
	}
	if policy.MaxBytes == 0 {
		policy.MaxBytes = defaultPasswordMaxBytes
	}
	if err := config.ValidatePasswordCache(policy); err != nil {
		return policy, fmt.Errorf("validate password cache policy: %w", err)
	}
	return policy, nil
}

func newCredentialStore(policy config.EffectivePasswordCache, now func() time.Time) (*credentialStore, error) {
	if now == nil {
		now = time.Now
	}
	store := &credentialStore{policy: policy, now: now, records: make(map[[32]byte]*credentialRecord), aliases: make(map[[32]byte][32]byte)}
	if _, err := rand.Read(store.verifierKey[:]); err != nil {
		return nil, fmt.Errorf("initialize credential verifier key: %w", err)
	}
	return store, nil
}

func (s *credentialStore) verifier(identity [32]byte, password []byte) [32]byte {
	hash := hmac.New(sha256.New, s.verifierKey[:])
	hash.Write([]byte("adbind-memory-credential-v1\x00"))
	hash.Write(identity[:])
	hash.Write(password)
	var result [32]byte
	hash.Sum(result[:0])
	return result
}

func (s *credentialStore) matches(record *credentialRecord, password []byte) bool {
	candidate := s.verifier(record.token.key, password)
	return subtle.ConstantTimeCompare(record.verifier[:], candidate[:]) == 1
}

func credentialAlias(name string) [32]byte {
	if dn, err := ldap.ParseDN(name); err == nil && len(dn.RDNs) > 0 {
		// Name aliases are conservative; only this proven spelling is retained.
		return sha256.Sum256([]byte("dn:" + ldapcache.CanonicalDNKey(dn)))
	}
	// ASCII case-insensitivity is safe for proven AD name spellings. Do not
	// merge Unicode names using lowercasing (for example dotted I and i).
	normalized := []byte("name:" + name)
	for index, value := range normalized {
		if value >= 'A' && value <= 'Z' {
			normalized[index] = value + ('a' - 'A')
		}
	}
	return sha256.Sum256(normalized)
}

func (s *credentialStore) remove(record *credentialRecord) {
	s.erasePassword(record)
	clear(record.verifier[:])
	for _, alias := range record.aliases {
		if s.aliases[alias] == record.token.key {
			delete(s.aliases, alias)
		}
	}
	delete(s.records, record.token.key)
	s.stats.Bytes -= record.bytes
	s.stats.Entries--
	s.lru.Remove(record.lru)
	record.lru = nil
}

func (s *credentialStore) erasePassword(record *credentialRecord) {
	if record.password == nil {
		return
	}
	size := int64(len(record.password))
	clear(record.password)
	record.password = nil
	record.bytes -= size
	s.stats.Bytes -= size
	s.stats.PasswordBytes -= size
	s.stats.Passwords--
}

func (s *credentialStore) alignGenerationLocked(generation string) {
	if s.generation != generation {
		for _, record := range s.records {
			s.remove(record)
			s.stats.Invalidated++
		}
		s.generation = generation
		s.revision++
	}
}

func (s *credentialStore) expireRecordLocked(record *credentialRecord, now time.Time) bool {
	if !now.Before(record.retained) {
		s.remove(record)
		s.stats.Expired++
		return true
	}
	if record.password != nil && !now.Before(record.passwordUntil) {
		s.erasePassword(record)
		s.stats.PasswordExpired++
	}
	return false
}

func (s *credentialStore) align(generation string) {
	s.alignGenerationLocked(generation)
	if len(s.records) == 0 {
		return
	}
	now := s.now()
	for _, record := range s.records {
		s.expireRecordLocked(record, now)
	}
}

func (s *credentialStore) revisionFor(generation string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alignGenerationLocked(generation)
	return s.revision
}

func (s *credentialStore) match(name string, password []byte, generation string) (credentialMatch, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alignGenerationLocked(generation)
	if s.closed {
		s.stats.Misses++
		return credentialMatch{}, false
	}
	key, proven := s.aliases[credentialAlias(name)]
	record := s.records[key]
	if !proven || record == nil {
		s.stats.Misses++
		return credentialMatch{}, false
	}
	now := s.now()
	if s.expireRecordLocked(record, now) || !s.matches(record, password) {
		s.stats.Misses++
		return credentialMatch{}, false
	}
	s.lru.MoveToFront(record.lru)
	return credentialMatch{record.token, record.identity, record.dn, record.pool, record.absolute, now.Before(record.fresh)}, true
}

func (s *credentialStore) put(identity, dn, name, pool string, password []byte, generation string, revision uint64) (credentialMatch, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.align(generation)
	if s.closed {
		return credentialMatch{}, false
	}
	key := sha256.Sum256([]byte(identity))
	if record := s.records[key]; identity != "" && record != nil {
		s.remove(record)
	}
	if identity == "" || dn == "" || name == "" || len(password) == 0 || len(password) > maxCredentialPasswordBytes {
		s.stats.Rejected++
		return credentialMatch{}, false
	}
	if revision != s.revision {
		return credentialMatch{}, false
	}
	aliases := [][32]byte{credentialAlias(name)}
	if alias := credentialAlias(dn); alias != aliases[0] {
		aliases = append(aliases, alias)
	}
	size := int64(credentialMetadataCharge + len(identity) + len(dn) + len(pool) + len(password) + len(aliases)*credentialAliasCharge)
	if size > s.policy.MaxBytes {
		s.stats.Rejected++
		return credentialMatch{}, false
	}
	s.invalidateConflictingAliases(key, aliases)
	if !s.makeRoomLocked(size) {
		return credentialMatch{}, false
	}
	s.next++
	now := s.now()
	record := &credentialRecord{
		token: credentialToken{key, s.next}, identity: identity, dn: dn, pool: pool,
		aliases: aliases, password: bytes.Clone(password), verifier: s.verifier(key, password),
		retained: now.Add(s.policy.VerifierTTL), passwordUntil: now.Add(min(credentialPasswordTTL, s.policy.AbsoluteTTL)),
		live: now, fresh: now.Add(s.policy.FreshTTL), absolute: now.Add(s.policy.AbsoluteTTL), bytes: size,
	}
	record.lru = s.lru.PushFront(record)
	s.records[key] = record
	for _, alias := range aliases {
		s.aliases[alias] = key
	}
	s.stats.Entries++
	s.stats.Bytes += size
	s.stats.Passwords++
	s.stats.PasswordBytes += int64(len(password))
	s.stats.Live++
	s.scheduleExpiry()
	return credentialMatch{record.token, identity, dn, pool, record.absolute, s.now().Before(record.fresh)}, true
}

func (s *credentialStore) makeRoomLocked(size int64) bool {
	for s.stats.Entries >= s.policy.MaxEntries || s.stats.Bytes+size > s.policy.MaxBytes {
		tail := s.lru.Back()
		if tail == nil {
			return false
		}
		record, ok := tail.Value.(*credentialRecord)
		if !ok || record == nil {
			return false
		}
		s.remove(record)
		s.stats.Evicted++
	}
	return true
}

func (s *credentialStore) invalidateConflictingAliases(key [32]byte, aliases [][32]byte) {
	for _, alias := range aliases {
		prior, ok := s.aliases[alias]
		if !ok || prior == key {
			continue
		}
		if record := s.records[prior]; record != nil {
			s.remove(record)
			s.stats.Invalidated++
		}
	}
}

func (s *credentialStore) scheduleExpiry() {
	if s.closed || len(s.records) == 0 {
		return
	}
	var earliest time.Time
	for _, record := range s.records {
		expiry := record.retained
		if record.password != nil {
			expiry = minTime(expiry, record.passwordUntil)
		}
		if earliest.IsZero() || expiry.Before(earliest) {
			earliest = expiry
		}
	}
	if s.expiry != nil {
		if !earliest.Before(s.expiryAt) {
			return
		}
		s.expiry.Stop()
	}
	s.expiryAt = earliest
	s.expiryRevision++
	revision := s.expiryRevision
	s.expiry = time.AfterFunc(max(time.Millisecond, earliest.Sub(s.now())), func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if revision != s.expiryRevision {
			return
		}
		s.expiry = nil
		s.align(s.generation)
		s.scheduleExpiry()
	})
}

func (s *credentialStore) valid(token credentialToken, generation string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alignGenerationLocked(generation)
	return s.currentRecord(token) != nil
}

// currentRecord requires the store lock and an aligned generation.
func (s *credentialStore) currentRecord(token credentialToken) *credentialRecord {
	record := s.records[token.key]
	if s.closed || record == nil || record.token != token {
		return nil
	}
	now := s.now()
	if s.expireRecordLocked(record, now) || !now.Before(record.absolute) {
		return nil
	}
	return record
}

func (s *credentialStore) copyPassword(token credentialToken, generation string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alignGenerationLocked(generation)
	record := s.currentRecord(token)
	if record == nil || record.password == nil {
		return nil, false
	}
	return bytes.Clone(record.password), true
}

func (s *credentialStore) passwordAvailable(token credentialToken, generation string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alignGenerationLocked(generation)
	record := s.currentRecord(token)
	return record != nil && record.password != nil
}

func (s *credentialStore) observe(identity string, password []byte, unsafe bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Every hazard fences fills from that in-flight request, including a first
	// live success for which there was no prior record to invalidate.
	s.revision++
	if record := s.records[sha256.Sum256([]byte(identity))]; record != nil &&
		(unsafe || s.matches(record, password)) {
		s.remove(record)
		s.stats.Invalidated++
	}
	if unsafe {
		s.stats.Unsafe++
	}
}

func (s *credentialStore) hit(outage bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if outage {
		s.stats.Outage++
	} else {
		s.stats.Fresh++
	}
}

func (s *credentialStore) snapshot(generation string) CredentialStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.align(generation)
	return s.stats
}

func (s *credentialStore) observeDirectory(result *ldap.SearchResult) {
	if result == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range result.Entries {
		if entry == nil || !slices.ContainsFunc(entry.Attributes, unsafeCredentialAttribute) {
			continue
		}
		key, proven := s.aliases[credentialAlias(entry.DN)]
		if record := s.records[key]; proven && record != nil {
			s.remove(record)
			s.stats.Invalidated++
		}
		s.revision++
		s.stats.Unsafe++
	}
}

func unsafeCredentialAttribute(attribute *ldap.EntryAttribute) bool {
	if attribute == nil {
		return false
	}
	name := strings.ToLower(attribute.Name)
	switch name {
	case "pwdlastset", "usnchanged":
		// An explicit password-state observation conservatively retires credentials.
		return true
	case "useraccountcontrol", "msds-user-account-control-computed", attrKeyLockoutTime:
		if len(attribute.Values) != 1 {
			return true
		}
		value, err := strconv.ParseUint(attribute.Values[0], 10, 64)
		if name == attrKeyLockoutTime {
			return err != nil || value != 0
		}
		return err != nil || value&(uacAccountDisable|uacLockout) != 0
	default:
		return false
	}
}

func (s *credentialStore) close() {
	s.clear(true)
}

func (s *credentialStore) clear(terminal bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expiryRevision++
	if s.expiry != nil {
		s.expiry.Stop()
		s.expiry = nil
	}
	for _, record := range s.records {
		s.remove(record)
		s.stats.Invalidated++
	}
	s.closed = s.closed || terminal
	if terminal {
		clear(s.verifierKey[:])
	}
	s.revision++
}

func minTime(left, right time.Time) time.Time {
	if right.Before(left) {
		return right
	}
	return left
}
