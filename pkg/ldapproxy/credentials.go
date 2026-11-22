package ldapproxy

import (
	"bytes"
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

type credentialToken struct {
	key [32]byte
	id  uint64
}

type credentialRecord struct {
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
	records        map[[32]byte]*list.Element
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
	credentialMetadataCharge = 576
	credentialPasswordTTL    = 5 * time.Minute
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
		policy.FreshTTL = time.Minute
	}
	if policy.AbsoluteTTL == 0 {
		policy.AbsoluteTTL = time.Hour
	}
	if policy.VerifierTTL == 0 {
		policy.VerifierTTL = 8 * time.Hour
	}
	if policy.MaxEntries == 0 {
		policy.MaxEntries = 1000
	}
	if policy.MaxBytes == 0 {
		policy.MaxBytes = 4 << 20
	}
	if err := config.ValidatePasswordCache(policy); err != nil {
		return policy, err
	}
	return policy, nil
}

func newCredentialStore(policy config.EffectivePasswordCache, now func() time.Time) (*credentialStore, error) {
	store := &credentialStore{policy: policy, now: now, records: make(map[[32]byte]*list.Element), aliases: make(map[[32]byte][32]byte)}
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
	copy(result[:], hash.Sum(nil))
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

func (s *credentialStore) remove(element *list.Element) {
	record := element.Value.(*credentialRecord)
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
	s.lru.Remove(element)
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

func (s *credentialStore) align(generation string) {
	if s.generation != generation {
		for _, element := range s.records {
			s.remove(element)
			s.stats.Invalidated++
		}
		s.generation = generation
		s.revision++
	}
	for _, element := range s.records {
		record := element.Value.(*credentialRecord)
		if !s.now().Before(record.retained) {
			s.remove(element)
			s.stats.Expired++
		} else if record.password != nil && !s.now().Before(record.passwordUntil) {
			s.erasePassword(record)
			s.stats.PasswordExpired++
		}
	}
}

func (s *credentialStore) revisionFor(generation string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.align(generation)
	return s.revision
}

func (s *credentialStore) match(name string, password []byte, generation string) (credentialMatch, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.align(generation)
	key, proven := s.aliases[credentialAlias(name)]
	element := s.records[key]
	if s.closed || !proven || element == nil || !s.matches(element.Value.(*credentialRecord), password) {
		s.stats.Misses++
		return credentialMatch{}, false
	}
	record := element.Value.(*credentialRecord)
	s.lru.MoveToFront(element)
	return credentialMatch{record.token, record.identity, record.dn, record.pool, record.absolute, s.now().Before(record.fresh)}, true
}

func (s *credentialStore) put(identity, dn, name, pool string, password []byte, generation string, revision uint64) (credentialMatch, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.align(generation)
	if s.closed {
		return credentialMatch{}, false
	}
	key := sha256.Sum256([]byte(identity))
	if identity != "" {
		if element := s.records[key]; element != nil {
			s.remove(element)
		}
	}
	if identity == "" || dn == "" || name == "" || len(password) == 0 || len(password) > 65536 {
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
	size := int64(credentialMetadataCharge + len(identity) + len(dn) + len(pool) + len(password) + len(aliases)*64)
	if size > s.policy.MaxBytes {
		s.stats.Rejected++
		return credentialMatch{}, false
	}
	for _, alias := range aliases {
		if prior, ok := s.aliases[alias]; ok && prior != key {
			if element := s.records[prior]; element != nil {
				s.remove(element)
				s.stats.Invalidated++
			}
		}
	}
	for s.stats.Entries >= s.policy.MaxEntries || s.stats.Bytes+size > s.policy.MaxBytes {
		s.remove(s.lru.Back())
		s.stats.Evicted++
	}
	s.next++
	now := s.now()
	record := &credentialRecord{
		token: credentialToken{key, s.next}, identity: identity, dn: dn, pool: pool,
		aliases: aliases, password: bytes.Clone(password), verifier: s.verifier(key, password),
		retained: now.Add(s.policy.VerifierTTL), passwordUntil: now.Add(min(credentialPasswordTTL, s.policy.AbsoluteTTL)),
		live: now, fresh: now.Add(s.policy.FreshTTL), absolute: now.Add(s.policy.AbsoluteTTL), bytes: size,
	}
	s.records[key] = s.lru.PushFront(record)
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

func (s *credentialStore) scheduleExpiry() {
	if s.closed || len(s.records) == 0 {
		return
	}
	var earliest time.Time
	for _, element := range s.records {
		record := element.Value.(*credentialRecord)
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
	s.align(generation)
	element := s.records[token.key]
	return !s.closed && element != nil && element.Value.(*credentialRecord).token == token && s.now().Before(element.Value.(*credentialRecord).absolute)
}

func (s *credentialStore) copyPassword(token credentialToken, generation string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.align(generation)
	element := s.records[token.key]
	if s.closed || element == nil || element.Value.(*credentialRecord).token != token ||
		!s.now().Before(element.Value.(*credentialRecord).absolute) || element.Value.(*credentialRecord).password == nil {
		return nil, false
	}
	return bytes.Clone(element.Value.(*credentialRecord).password), true
}

func (s *credentialStore) passwordAvailable(token credentialToken, generation string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.align(generation)
	element := s.records[token.key]
	return !s.closed && element != nil && element.Value.(*credentialRecord).token == token &&
		s.now().Before(element.Value.(*credentialRecord).absolute) && element.Value.(*credentialRecord).password != nil
}

func (s *credentialStore) observe(identity string, password []byte, unsafe bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Every hazard fences fills from that in-flight request, including a first
	// live success for which there was no prior record to invalidate.
	s.revision++
	if element := s.records[sha256.Sum256([]byte(identity))]; element != nil &&
		(unsafe || s.matches(element.Value.(*credentialRecord), password)) {
		s.remove(element)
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
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range result.Entries {
		unsafe := false
		for _, attribute := range entry.Attributes {
			name := strings.ToLower(attribute.Name)
			switch name {
			case "pwdlastset", "usnchanged":
				// An explicit password-state observation conservatively retires
				// credentials; query caches never infer a credential baseline.
				unsafe = true
			case "useraccountcontrol", "msds-user-account-control-computed", "lockouttime":
				if len(attribute.Values) != 1 {
					unsafe = true
					continue
				}
				value, err := strconv.ParseUint(attribute.Values[0], 10, 64)
				unsafe = unsafe || err != nil || name == "lockouttime" && value != 0 ||
					name != "lockouttime" && value&(2|16) != 0
			}
		}
		if !unsafe {
			continue
		}
		key, proven := s.aliases[credentialAlias(entry.DN)]
		if element := s.records[key]; proven && element != nil {
			s.remove(element)
			s.stats.Invalidated++
		}
		s.revision++
		s.stats.Unsafe++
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
	for _, element := range s.records {
		s.remove(element)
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
