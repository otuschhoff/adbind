package ldapcache

import (
	"bytes"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ldap/v3"
)

const (
	snapshotBaseOverhead   = 256
	projectionAttrOverhead = 32
	entryBaseOverhead      = 128
	attributeBaseOverhead  = 96
	attributeValueOverhead = 32
)

// QueryRevision fences proxy snapshots when existing directory storage observes
// updates/deletes. Authorization-scoped snapshots never enter that persistence.
func (s *State) QueryRevision() uint64 {
	if s == nil {
		return 0
	}
	return s.revision.Load()
}

// InvalidateQueries advances the runtime's revision used to fence query
// snapshots after directory storage changes.
func (s *State) InvalidateQueries() {
	if s != nil {
		s.revision.Add(1)
	}
}

// QuerySnapshot holds an LDAP search result and the metadata used to decide
// whether it can answer another query within the same authorization scope.
type QuerySnapshot struct {
	Result     *ldap.SearchResult
	Code       uint16
	Projection []string
	Reusable   bool
	MissingDN  string
	Revision   uint64
	ObservedAt time.Time
}

type queryRecord struct {
	key, scope   [32]byte
	snapshot     QuerySnapshot
	byDN         map[string]*ldap.Entry
	expires      time.Time
	bytes, count int
	newer, older *queryRecord
}

// QueryCacheStats reports current cache usage and cumulative event counts.
// Entries counts both LDAP entries and one metadata entry per snapshot.
type QueryCacheStats struct {
	Entries, Bytes               int
	Evictions, Expired, Rejected uint64
	Invalidations                uint64
}

// QueryCache accounts results and lookup/projection metadata in one bounded,
// memory-only pool using the same Policy as existing directory storage.
type QueryCache struct {
	mu                           sync.Mutex
	policy                       Policy
	now                          func() time.Time
	records                      map[[32]byte]*queryRecord
	newest, oldest               *queryRecord
	bytes, count                 int
	revision                     uint64
	evictions, expired, rejected uint64
}

// NewQueryCache creates an empty memory-only cache after normalizing policy.
// If now is nil, it uses time.Now to determine snapshot expiry.
func NewQueryCache(policy Policy, now func() time.Time) (*QueryCache, error) {
	policy, err := NormalizePolicy(policy)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &QueryCache{policy: policy, now: now, records: make(map[[32]byte]*queryRecord)}, nil
}

// Revision returns the cache-local revision to capture before a query intended
// to populate the cache. It is independent of QueryRevision.
func (c *QueryCache) Revision() uint64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.revision
}

// Clear discards all snapshots and advances the revision so in-flight queries
// cannot repopulate the cache using the previous revision.
func (c *QueryCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.records)
	c.newest, c.oldest = nil, nil
	c.bytes, c.count = 0, 0
	c.revision++
}

func (c *QueryCache) unlink(record *queryRecord) {
	if record.newer == nil {
		c.newest = record.older
	} else {
		record.newer.older = record.older
	}
	if record.older == nil {
		c.oldest = record.newer
	} else {
		record.older.newer = record.newer
	}
	record.newer, record.older = nil, nil
}

func (c *QueryCache) pushNewest(record *queryRecord) {
	record.older = c.newest
	if c.newest == nil {
		c.oldest = record
	} else {
		c.newest.newer = record
	}
	c.newest = record
}

func (c *QueryCache) touch(record *queryRecord) {
	if record != c.newest {
		c.unlink(record)
		c.pushNewest(record)
	}
}

func (c *QueryCache) remove(record *queryRecord) {
	delete(c.records, record.key)
	c.bytes -= record.bytes
	c.count -= record.count
	c.unlink(record)
}

func (c *QueryCache) currentTime() time.Time {
	if c.now == nil {
		return time.Now()
	}
	return c.now()
}

func (c *QueryCache) prune() {
	now := c.currentTime()
	for record := c.oldest; record != nil; {
		newer := record.newer
		if !now.Before(record.expires) {
			c.remove(record)
			c.expired++
		}
		record = newer
	}
}

// Stats prunes expired snapshots before reporting current usage and counters.
func (c *QueryCache) Stats() QueryCacheStats {
	if c == nil {
		return QueryCacheStats{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.records == nil {
		return QueryCacheStats{}
	}
	c.prune()
	return QueryCacheStats{c.count, c.bytes, c.evictions, c.expired, c.rejected, c.revision}
}

// CloneResult copies the entries of a non-nil LDAP result, representing
// attribute values as independent byte slices. It omits controls and referrals.
func CloneResult(result *ldap.SearchResult) *ldap.SearchResult {
	if result == nil {
		return nil
	}
	clonedResult := &ldap.SearchResult{
		Entries: make([]*ldap.Entry, 0, len(result.Entries)),
	}
	for _, entry := range result.Entries {
		if entry == nil {
			continue
		}
		cloned := &ldap.Entry{
			DN:         entry.DN,
			Attributes: make([]*ldap.EntryAttribute, 0, len(entry.Attributes)),
		}
		for _, attribute := range entry.Attributes {
			if attribute == nil {
				continue
			}
			cloned.Attributes = append(cloned.Attributes, cloneEntryAttribute(attribute))
		}
		clonedResult.Entries = append(clonedResult.Entries, cloned)
	}
	return clonedResult
}

func cloneEntryAttribute(attribute *ldap.EntryAttribute) *ldap.EntryAttribute {
	attr := &ldap.EntryAttribute{Name: attribute.Name}
	if len(attribute.ByteValues) != 0 {
		attr.ByteValues = make([][]byte, 0, len(attribute.ByteValues))
		for _, value := range attribute.ByteValues {
			attr.ByteValues = append(attr.ByteValues, bytes.Clone(value))
		}
		return attr
	}
	// Copy directly from Values without an intermediate rawValues slice.
	attr.ByteValues = make([][]byte, 0, len(attribute.Values))
	for _, value := range attribute.Values {
		attr.ByteValues = append(attr.ByteValues, []byte(value))
	}
	return attr
}

func rawValues(attribute *ldap.EntryAttribute) [][]byte {
	if len(attribute.ByteValues) != 0 {
		return attribute.ByteValues
	}
	values := make([][]byte, len(attribute.Values))
	for i, value := range attribute.Values {
		values[i] = []byte(value)
	}
	return values
}

func snapshotBytes(snapshot QuerySnapshot) (int, error) {
	if snapshot.Result == nil || len(snapshot.Result.Controls) != 0 || len(snapshot.Result.Referrals) != 0 {
		return 0, errors.New("query cache requires a complete control-free result")
	}
	size := snapshotBaseOverhead + len(snapshot.MissingDN)
	for _, attr := range snapshot.Projection {
		size += len(attr) + projectionAttrOverhead
	}
	for _, entry := range snapshot.Result.Entries {
		if entry == nil {
			return 0, errors.New("query cache received a nil entry")
		}
		size += len(entry.DN) + entryBaseOverhead
		for _, attribute := range entry.Attributes {
			if attribute == nil {
				return 0, errors.New("query cache received a nil attribute")
			}
			size += attributeBytes(attribute)
		}
	}
	return size, nil
}

func attributeBytes(attribute *ldap.EntryAttribute) int {
	size := len(attribute.Name) + attributeBaseOverhead
	if len(attribute.ByteValues) != 0 {
		for _, value := range attribute.ByteValues {
			size += len(value) + attributeValueOverhead
		}
		return size
	}
	for _, value := range attribute.Values {
		size += len(value) + attributeValueOverhead
	}
	return size
}

func equalAttributes(left, right *ldap.Entry, projection, other []string) bool {
	for _, name := range projection {
		if slices.Contains(other, name) && !slices.EqualFunc(left.GetRawAttributeValues(name), right.GetRawAttributeValues(name), bytes.Equal) {
			return false
		}
	}
	return true
}

// appendLenPrefixed writes "<len(s)>:<s...>" into b using a stack buffer.
func appendLenPrefixed(b *strings.Builder, s string) {
	var numBuf [20]byte
	b.Write(strconv.AppendInt(numBuf[:0], int64(len(s)), 10))
	b.WriteByte(':')
	b.WriteString(s)
}

func appendCanonicalAttr(b *strings.Builder, attrType, attrValue string) {
	name, value := EqualFoldKey(attrType), EqualFoldKey(attrValue)
	appendLenPrefixed(b, name)
	appendLenPrefixed(b, value)
}

func decimalLen(n int) int {
	digits := 1
	for n >= 10 {
		n /= 10
		digits++
	}
	return digits
}

// appendCanonicalRDN encodes one RDN into key, fast-pathing the common
// single-attribute RDN without intermediate slice or fmt.Sprintf allocations.
func appendCanonicalRDN(key *strings.Builder, count int, at func(int) (string, string, bool)) {
	if count == 1 {
		attrType, attrValue, ok := at(0)
		if ok {
			name, value := EqualFoldKey(attrType), EqualFoldKey(attrValue)
			encodedLen := decimalLen(len(name)) + 1 + len(name) + decimalLen(len(value)) + 1 + len(value)
			var numBuf [20]byte
			key.Write(strconv.AppendInt(numBuf[:0], int64(encodedLen), 10))
			key.WriteByte(':')
			appendLenPrefixed(key, name)
			appendLenPrefixed(key, value)
		}
		key.WriteByte(0)
		return
	}
	attributes := make([]string, 0, count)
	var attrBuf strings.Builder
	for i := range count {
		attrType, attrValue, ok := at(i)
		if !ok {
			continue
		}
		attrBuf.Reset()
		appendCanonicalAttr(&attrBuf, attrType, attrValue)
		attributes = append(attributes, attrBuf.String())
	}
	slices.Sort(attributes)
	for _, attr := range attributes {
		appendLenPrefixed(key, attr)
	}
	key.WriteByte(0)
}

// CanonicalDNKey preserves LDAP EqualFold equivalence, including multi-valued
// RDN ordering, without Unicode lowercasing collisions.
func CanonicalDNKey(dn *ldap.DN) string {
	if dn == nil {
		return ""
	}
	var key strings.Builder
	for _, rdn := range dn.RDNs {
		if rdn == nil {
			continue
		}
		attrs := rdn.Attributes
		appendCanonicalRDN(&key, len(attrs), func(i int) (string, string, bool) {
			if attrs[i] == nil {
				return "", "", false
			}
			return attrs[i].Type, attrs[i].Value, true
		})
	}
	return key.String()
}

// EqualFoldKey preserves strings.EqualFold equivalence, unlike lowercasing.
func EqualFoldKey(value string) string {
	hasLower := false
	for i := range len(value) {
		c := value[i]
		if c >= 0x80 {
			return equalFoldKeyUnicode(value)
		}
		if c >= 'a' && c <= 'z' {
			hasLower = true
		}
	}
	if !hasLower {
		return value
	}
	buf := make([]byte, len(value))
	for i := range len(value) {
		c := value[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		buf[i] = c
	}
	return string(buf)
}

func equalFoldKeyUnicode(value string) string {
	return strings.Map(func(value rune) rune {
		minimum := value
		for next := unicode.SimpleFold(value); next != value; next = unicode.SimpleFold(next) {
			if next < minimum {
				minimum = next
			}
		}
		return minimum
	}, value)
}

// CanonicalSDKDNKey preserves LDAP EqualFold equivalence for an ad/ldap.DN,
// producing the same canonical key format as CanonicalDNKey.
func CanonicalSDKDNKey(dn *adldap.DN) string {
	if dn == nil {
		return ""
	}
	var key strings.Builder
	for _, rdn := range dn.RDNs() {
		attrs := rdn.Attributes
		appendCanonicalRDN(&key, len(attrs), func(i int) (string, string, bool) {
			return attrs[i].Type, attrs[i].Value, true
		})
	}
	return key.String()
}

// Put attempts to store a copy of a complete result without controls or
// referrals, with a lifetime capped by policy. A stale revision prevents the
// store and is returned unchanged. Otherwise Put reports whether it stored
// the snapshot and returns the resulting cache revision. Observations that
// contradict cached data in the same scope can advance the revision even
// when the new snapshot is not stored.
func (c *QueryCache) Put(key, scope [32]byte, snapshot QuerySnapshot, ttl time.Duration, revision uint64) (bool, uint64, error) {
	if c == nil {
		return false, revision, errors.New("query cache is nil")
	}
	size, err := snapshotBytes(snapshot)
	if err != nil {
		return false, revision, err
	}
	freshEntries, dnKeys, err := indexSnapshotEntries(snapshot.Result.Entries)
	if err != nil {
		return false, revision, err
	}
	missingKey := canonicalOptionalDN(snapshot.MissingDN)
	count := len(snapshot.Result.Entries) + 1
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.records == nil {
		return false, revision, errors.New("query cache is nil")
	}
	c.prune()
	if revision != c.revision {
		return false, revision, nil
	}
	// An observed conflicting projection invalidates complete query dependencies,
	// not just a group's member list. In-flight fills carry the prior revision.
	if c.conflictsWithSnapshot(scope, snapshot, missingKey, freshEntries) {
		for _, record := range c.records {
			c.remove(record)
		}
		c.revision++
	}
	if ttl <= 0 {
		return false, c.revision, nil
	}
	if size > c.policy.MaxRecordBytes || size > c.policy.MaxBytes || count > c.policy.MaxEntries {
		c.rejected++
		return false, c.revision, nil
	}
	c.storeRecordLocked(key, scope, snapshot, dnKeys, ttl, size, count)
	return true, c.revision, nil
}

func canonicalOptionalDN(raw string) string {
	if raw == "" {
		return ""
	}
	parsed, err := ldap.ParseDN(raw)
	if err != nil {
		return ""
	}
	return CanonicalDNKey(parsed)
}

func (c *QueryCache) storeRecordLocked(key, scope [32]byte, snapshot QuerySnapshot, dnKeys []string, ttl time.Duration, size, count int) {
	if record := c.records[key]; record != nil {
		c.remove(record)
	}
	for c.oldest != nil && (c.count > c.policy.MaxEntries-count || c.bytes > c.policy.MaxBytes-size) {
		c.remove(c.oldest)
		c.evictions++
	}
	snapshot.Result = CloneResult(snapshot.Result)
	snapshot.Projection = slices.Clone(snapshot.Projection)
	now := c.currentTime()
	if snapshot.ObservedAt.IsZero() {
		snapshot.ObservedAt = now
	}
	byDN := make(map[string]*ldap.Entry, len(snapshot.Result.Entries))
	for i, entry := range snapshot.Result.Entries {
		byDN[dnKeys[i]] = entry
	}
	record := &queryRecord{key: key, scope: scope, snapshot: snapshot, byDN: byDN, expires: now.Add(min(ttl, c.policy.TTL)), bytes: size, count: count}
	c.records[key] = record
	c.pushNewest(record)
	c.bytes += size
	c.count += count
}

func indexSnapshotEntries(entries []*ldap.Entry) (map[string]*ldap.Entry, []string, error) {
	index := make(map[string]*ldap.Entry, len(entries))
	keys := make([]string, len(entries))
	for i, entry := range entries {
		if entry == nil {
			return nil, nil, errors.New("query cache received a nil entry")
		}
		dn, err := ldap.ParseDN(entry.DN)
		if err != nil {
			return nil, nil, errors.New("query cache received invalid DN")
		}
		key := CanonicalDNKey(dn)
		if index[key] != nil {
			return nil, nil, errors.New("query cache received duplicate object DN")
		}
		index[key] = entry
		keys[i] = key
	}
	return index, keys, nil
}

func (c *QueryCache) conflictsWithSnapshot(scope [32]byte, snapshot QuerySnapshot, missingKey string, freshEntries map[string]*ldap.Entry) bool {
	for _, record := range c.records {
		if record.scope != scope {
			continue
		}
		if snapshotsConflict(record, snapshot, missingKey, freshEntries) {
			return true
		}
	}
	return false
}

func snapshotsConflict(record *queryRecord, snapshot QuerySnapshot, missingKey string, freshEntries map[string]*ldap.Entry) bool {
	if missingKey != "" && record.byDN[missingKey] != nil {
		return true
	}
	if !record.snapshot.Reusable || !snapshot.Reusable {
		return false
	}
	for dnKey, fresh := range freshEntries {
		if old := record.byDN[dnKey]; old != nil && !equalAttributes(old, fresh, record.snapshot.Projection, snapshot.Projection) {
			return true
		}
	}
	return false
}

// Get returns an independent copy of the unexpired snapshot at key, tagged
// with the current cache revision, and marks it as recently used.
func (c *QueryCache) Get(key [32]byte) (QuerySnapshot, bool) {
	if c == nil {
		return QuerySnapshot{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.records == nil {
		return QuerySnapshot{}, false
	}
	c.prune()
	record := c.records[key]
	if record == nil {
		return QuerySnapshot{}, false
	}
	c.touch(record)
	snapshot := record.snapshot
	snapshot.Revision = c.revision
	snapshot.Result = CloneResult(snapshot.Result)
	snapshot.Projection = slices.Clone(snapshot.Projection)
	return snapshot, true
}

// Reuse requires one complete snapshot covering every requested and predicate
// attribute. Unknown predicates/projections never establish absence.
func (c *QueryCache) Reuse(scope [32]byte, dn string, projection, predicates []string,
	match func(*ldap.Entry) (bool, bool), typesOnly bool, negativeTTL time.Duration,
) (QuerySnapshot, bool) {
	if c == nil || match == nil {
		return QuerySnapshot{}, false
	}
	targetDN, err := ldap.ParseDN(dn)
	if err != nil {
		return QuerySnapshot{}, false
	}
	targetKey := CanonicalDNKey(targetDN)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.records == nil {
		return QuerySnapshot{}, false
	}
	c.prune()
	required := append(slices.Clone(projection), predicates...)
	for record := c.newest; record != nil; record = record.older {
		if record.scope != scope || !record.snapshot.Reusable || record.snapshot.Code != 0 {
			continue
		}
		if !coversProjection(record.snapshot.Projection, required) {
			continue
		}
		if result := c.reuseEntry(record, targetKey, projection, match, typesOnly, negativeTTL); result != nil {
			c.touch(record)
			return QuerySnapshot{Result: result, Revision: c.revision}, true
		}
	}
	return QuerySnapshot{}, false
}

func coversProjection(available, required []string) bool {
	for _, name := range required {
		if name != "1.1" && !slices.Contains(available, name) {
			return false
		}
	}
	return true
}

func (c *QueryCache) reuseEntry(record *queryRecord, targetKey string, projection []string,
	match func(*ldap.Entry) (bool, bool), typesOnly bool, negativeTTL time.Duration,
) *ldap.SearchResult {
	entry := record.byDN[targetKey]
	if entry == nil {
		return nil
	}
	matches, known := match(entry)
	if !known {
		return nil
	}
	if matches {
		selected := projectCachedEntry(entry, projection, typesOnly)
		return &ldap.SearchResult{Entries: []*ldap.Entry{selected}}
	}
	if negativeTTL > 0 && c.currentTime().Before(record.snapshot.ObservedAt.Add(negativeTTL)) {
		return &ldap.SearchResult{}
	}
	return nil
}

func projectCachedEntry(entry *ldap.Entry, projection []string, typesOnly bool) *ldap.Entry {
	selected := &ldap.Entry{DN: entry.DN}
	for _, attr := range entry.Attributes {
		if !slices.Contains(projection, strings.ToLower(attr.Name)) {
			continue
		}
		cloned := &ldap.EntryAttribute{Name: attr.Name}
		if !typesOnly {
			for _, value := range rawValues(attr) {
				cloned.ByteValues = append(cloned.ByteValues, bytes.Clone(value))
			}
		}
		selected.Attributes = append(selected.Attributes, cloned)
	}
	return selected
}
