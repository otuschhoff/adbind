// Package ldapcache stores persistent LDAP object hints separately from
// authorization-scoped query snapshots, which are kept only in memory.
package ldapcache

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/ldap/v3"
)

const (
	ldapLegacyObjectPrefix = "ldap:obj:v1:"
	ldapObjectPrefix       = "ldap:obj:v2:"
	ldapIndexPrefix        = "ldap:idx:v2:"

	recordSchemaVersion       = 2
	defaultMaxEntries         = 10000
	defaultMaxBytes           = 64 << 20
	defaultMaxRecordBytes     = 1 << 20
	indexMaxEntriesMultiplier = 6
	indexMaxBytesDivisor      = 4
	maxSeenDCs                = 32
	maxDeleteBatch            = 128
)

// Default lifetime and minimum accepted limits for LDAP cache policies.
const (
	RecordTTL      = 5 * time.Minute
	MinTTL         = time.Second
	MinEntries     = 1
	MinBytes       = 4096
	MinRecordBytes = 1024
)

// Policy bounds the lifetime and storage of cached LDAP data.
// A zero field selects its default when the policy is normalized.
type Policy struct {
	TTL                                  time.Duration
	MaxEntries, MaxBytes, MaxRecordBytes int
}

// State owns policy, query invalidation, and debug settings shared by one runtime.
// The zero value uses the default policy.
type State struct {
	logger *logging.Logger

	stores   *persist.Owner
	policy   atomic.Pointer[Policy]
	revision atomic.Uint64
	debug    atomic.Bool
}

// NewState binds LDAP cache operations to the runtime's active store.
func NewState(appLogger *logging.Logger, stores *persist.Owner) *State {
	return &State{logger: appLogger, stores: stores}
}

// ActiveStore returns the store currently in use, or nil without persistence.
func (s *State) ActiveStore() *persist.Store {
	return s.Persistence().Active()
}

// Persistence returns the runtime owner shared with other cache consumers.
func (s *State) Persistence() *persist.Owner {
	if s == nil {
		return nil
	}
	return s.stores
}

// DefaultPolicy returns the built-in limits, independent of process configuration.
func DefaultPolicy() Policy {
	return Policy{
		TTL: RecordTTL, MaxEntries: defaultMaxEntries, MaxBytes: defaultMaxBytes, MaxRecordBytes: defaultMaxRecordBytes,
	}
}

// CurrentPolicy returns the active persistent-cache policy, or DefaultPolicy
// if no policy has been configured.
func (s *State) CurrentPolicy() Policy {
	if s != nil {
		if policy := s.policy.Load(); policy != nil {
			return *policy
		}
	}
	return DefaultPolicy()
}

// ConfigurePolicy normalizes and sets the runtime's persistent-cache policy
// and advances the query revision. An invalid policy leaves both unchanged.
func (s *State) ConfigurePolicy(policy Policy) error {
	if s == nil {
		return errors.New("LDAP cache state is nil")
	}
	policy, err := NormalizePolicy(policy)
	if err != nil {
		return err
	}
	s.policy.Store(&policy)
	s.InvalidateQueries()
	return nil
}

// NormalizePolicy fills zero fields from DefaultPolicy and rejects limits below
// the supported minimums or a per-record byte limit larger than the total.
func NormalizePolicy(policy Policy) (Policy, error) {
	defaults := DefaultPolicy()
	if policy.TTL == 0 {
		policy.TTL = defaults.TTL
	}
	if policy.MaxEntries == 0 {
		policy.MaxEntries = defaults.MaxEntries
	}
	if policy.MaxBytes == 0 {
		policy.MaxBytes = defaults.MaxBytes
	}
	if policy.MaxRecordBytes == 0 {
		policy.MaxRecordBytes = defaults.MaxRecordBytes
	}
	if policy.TTL < MinTTL || policy.MaxEntries < MinEntries || policy.MaxBytes < MinBytes || policy.MaxRecordBytes < MinRecordBytes || policy.MaxRecordBytes > policy.MaxBytes {
		return Policy{}, errors.New("invalid LDAP cache policy")
	}
	return policy, nil
}

// DomainForDN joins the lowercase DC components of dn with dots.
// It returns an empty string for an invalid DN or one with no DC components.
func DomainForDN(dn string) string {
	if domain, ok := domainForDNFast(dn); ok {
		return domain
	}
	return domainForDNSlow(dn)
}

func isVariantAttribute(name string) bool {
	switch name {
	case "whenchanged", "usnchanged", "usncreated":
		return true
	default:
		return false
	}
}

// SetDebug enables verbose LDAP cache logging for reads/writes/misses.
func (s *State) SetDebug(enabled bool) {
	if s != nil {
		s.debug.Store(enabled)
	}
}

func (s *State) debugf(format string, args ...any) {
	if s != nil && s.logger != nil && s.debug.Load() {
		s.logger.Debugf("[LDAPCACHE] "+format, args...)
	}
}

// ObjectRecord is the persisted state of a directory object, including
// attribute expiry and values that vary by domain controller.
type ObjectRecord struct {
	AttributeExpiry map[string]time.Time           `json:"attribute_expiry,omitempty" cbor:"5,keyasint,omitempty"`
	Version         int                            `json:"version" cbor:"1,keyasint"`
	ExpiresAt       time.Time                      `json:"expires_at" cbor:"4,keyasint"`
	DN              string                         `json:"dn" cbor:"2,keyasint"`
	UpdatedAt       time.Time                      `json:"updated_at" cbor:"3,keyasint"`
	Attributes      map[string][]string            `json:"attributes,omitempty" cbor:"6,keyasint,omitempty"`
	PerDCVariant    map[string]map[string][]string `json:"per_dc_variant,omitempty" cbor:"7,keyasint,omitempty"`
	SeenByDC        map[string]time.Time           `json:"seen_by_dc,omitempty" cbor:"8,keyasint,omitempty"`
}

func keyForDN(dn string) string {
	key, _ := keyAndDomainForDN(dn)
	return key
}

func keyAndDomainForDN(dn string) (string, string) {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return "", ""
	}
	domain := DomainForDN(dn)
	return ldapObjectPrefix + domain + ":" + strings.ToLower(dn), domain
}

// LoadObjectRecordByDN loads a cached/persisted record by DN.
// Returns (record, found, error).
func (s *State) LoadObjectRecordByDN(dn string, metrics ...*stats.Collector) (ObjectRecord, bool, error) {
	return s.LoadObjectRecordByDNFromStoreContext(context.Background(), s.ActiveStore(), dn, metrics...)
}

// LoadObjectRecordByDNFromStoreContext keeps point reads on the scan owner's store.
func (s *State) LoadObjectRecordByDNFromStoreContext(ctx context.Context, store *persist.Store, dn string, collectors ...*stats.Collector) (ObjectRecord, bool, error) {
	var metrics *stats.Collector
	if len(collectors) != 0 {
		metrics = collectors[0]
	}
	if ctx == nil {
		return ObjectRecord{}, false, errors.New("load LDAP object requires context")
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return ObjectRecord{}, false, fmt.Errorf("load LDAP object: %w", contextErr)
	}
	if store == nil {
		s.debugf("read miss dn=%q reason=no-store", dn)
		metrics.IncLDAPCacheMiss()
		return ObjectRecord{}, false, nil
	}
	lookupDN := strings.TrimSpace(dn)
	key := keyForDN(lookupDN)
	if key == "" {
		s.debugf("read miss dn=%q reason=empty-dn", dn)
		metrics.IncLDAPCacheMiss()
		return ObjectRecord{}, false, nil
	}
	var record ObjectRecord
	found, err := store.GetCBOR(key, &record)
	if err != nil {
		store.ReportFailure(persist.LDAPObject, persist.Read, err)
		return ObjectRecord{}, false, fmt.Errorf("load LDAP object: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ObjectRecord{}, false, fmt.Errorf("load LDAP object: %w", ctxErr)
	}
	if !found {
		s.debugf("read miss dn=%q", dn)
		metrics.IncLDAPCacheMiss()
		return record, false, nil
	}
	// Identical trimmed DNs necessarily produce the same key. Other spellings
	// still require normal key validation, not just a case-insensitive comparison.
	if (strings.TrimSpace(record.DN) != lookupDN && keyForDN(record.DN) != key) || !s.validRecordMetadata(record) {
		store.ReportFailure(persist.LDAPObject, persist.Read, persist.ErrCorrupt)
		return ObjectRecord{}, false, persist.ErrCorrupt
	}
	if !s.freshRecord(record) {
		return ObjectRecord{}, false, nil
	}
	pruneStaleAttributes(&record)
	s.debugf("read hit dn=%q attrs=%d seenByDC=%d", record.DN, len(record.Attributes), len(record.SeenByDC))
	metrics.IncLDAPCacheHit()
	return record, true, nil
}

// IterateObjectRecords iterates over all persisted LDAP object records.
// Expired records (if any) are skipped/cleaned up by the persistence layer.
func (s *State) IterateObjectRecords(onRecord func(record ObjectRecord) error) error {
	return s.IterateObjectRecordsFromStore(s.ActiveStore(), onRecord)
}

// IterateObjectRecordsFromStore binds a scan to its owner's store lifetime.
func (s *State) IterateObjectRecordsFromStore(store *persist.Store, onRecord func(record ObjectRecord) error) error {
	return s.IterateObjectRecordsFromStoreContext(context.Background(), store, onRecord)
}

// IterateObjectRecordsFromStoreContext binds a cancellable scan to its owner's store.
func (s *State) IterateObjectRecordsFromStoreContext(ctx context.Context, store *persist.Store, onRecord func(record ObjectRecord) error) error {
	return s.iterateObjectRecords(ctx, store, "", onRecord)
}

// IterateDomainObjectRecordsContext scans the domain key prefix and visits only
// records whose DN belongs to the domain. Corrupt records under the prefix abort
// the scan even if they would not reach onRecord.
func (s *State) IterateDomainObjectRecordsContext(ctx context.Context, store *persist.Store, domain string, onRecord func(ObjectRecord) error) error {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return errors.New("LDAP cache domain is empty")
	}
	return s.iterateObjectRecords(ctx, store, domain, onRecord)
}

// Writer carries the runtime diagnostics even when no store is active.
type Writer struct {
	store  *persist.Store
	State  *State
	Health *persist.HealthTracker
}

// ForStore pins writes in a multi-step operation to the store it started on.
func (w Writer) ForStore(store *persist.Store) Writer {
	w.store = store
	return w
}

func (w Writer) activeStore() *persist.Store {
	if w.store != nil {
		return w.store
	}
	return w.State.ActiveStore()
}

func (w Writer) report(store *persist.Store, op persist.Operation, err error) {
	if w.Health != nil {
		w.Health.ReportFailure(persist.LDAPObject, op, err)
		return
	}
	store.ReportFailure(persist.LDAPObject, op, err)
}

// SaveEntries attempts to cache each entry independently and does not return
// persistence failures. Use SaveProjectedEntries when the batch must be atomic.
func (w Writer) SaveEntries(dc string, entries []*ldap.Entry) {
	for _, entry := range entries {
		w.SaveEntry(dc, entry)
	}
}

// FlushAll removes all persisted LDAP object cache entries.
func (w Writer) FlushAll() (err error) {
	w.State.InvalidateQueries()
	store := w.activeStore()
	defer func() { w.report(store, persist.Clear, err) }()
	if store == nil {
		return nil
	}
	for _, prefix := range []string{ldapLegacyObjectPrefix, ldapObjectPrefix, ldapIndexPrefix} {
		if err := store.DeletePrefix(prefix); err != nil {
			return fmt.Errorf("flush LDAP cache: %w", err)
		}
	}
	return nil
}

// SaveEntry is best-effort; durable workflows must use SaveProjectedEntry.
func (w Writer) SaveEntry(dc string, entry *ldap.Entry) {
	if w.activeStore() == nil {
		return
	}
	_ = w.SaveProjectedEntry(dc, entry, nil)
}

// SaveProjectedEntry persists an observation of one object and returns any
// write error. The projection lets the cache discard stale values for requested
// attributes missing from the observation.
func (w Writer) SaveProjectedEntry(dc string, entry *ldap.Entry, projection []string) error {
	return w.SaveProjectedEntries(dc, []*ldap.Entry{entry}, projection)
}

func clearProjectedAttributes(record *ObjectRecord, dc string, projection []string) {
	if len(projection) == 0 {
		return
	}
	projected := make(map[string]bool, len(projection))
	for _, name := range projection {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "*" || name == "+" {
			record.Attributes = map[string][]string{}
			record.AttributeExpiry = map[string]time.Time{}
			record.PerDCVariant[dc] = map[string][]string{}
			return
		}
		projected[name] = true
		if isVariantAttribute(name) {
			delete(record.PerDCVariant[dc], name)
		} else {
			delete(record.Attributes, name)
			delete(record.AttributeExpiry, name)
		}
	}
	for name := range record.Attributes {
		if base, ranged := ldapattr.RangedAttributeBase(name); ranged && projected[base] {
			delete(record.Attributes, name)
			delete(record.AttributeExpiry, name)
		}
	}
}

// SaveProjectedEntries persists observations and enforces cache limits in one
// transaction. An empty projection merges observations without clearing
// unreturned attributes. It returns persist.ErrUnavailable if there is no store.
func (w Writer) SaveProjectedEntries(dc string, entries []*ldap.Entry, projection []string) (err error) {
	store := w.activeStore()
	defer func() { w.report(store, persist.Write, err) }()
	defer w.State.InvalidateQueries()
	if store == nil {
		return persist.ErrUnavailable
	}
	updateErr := store.Update(func(tx *persist.Transaction) error {
		for _, entry := range entries {
			if err := w.State.saveProjectedEntry(tx, dc, entry, projection); err != nil {
				return err
			}
		}
		policy := w.State.CurrentPolicy()
		if err := tx.EnforceLimits(ldapObjectPrefix, policy.MaxEntries, policy.MaxBytes); err != nil {
			return fmt.Errorf("enforce LDAP object limits: %w", err)
		}
		if err := tx.EnforceLimits(ldapIndexPrefix, policy.MaxEntries*indexMaxEntriesMultiplier, policy.MaxBytes/indexMaxBytesDivisor); err != nil {
			return fmt.Errorf("enforce LDAP index limits: %w", err)
		}
		return nil
	})
	if updateErr != nil {
		return fmt.Errorf("save projected LDAP entries: %w", updateErr)
	}
	return nil
}

func (s *State) saveProjectedEntry(tx *persist.Transaction, dc string, entry *ldap.Entry, projection []string) error {
	if entry == nil {
		s.debugf("write skipped reason=nil-entry")
		return nil
	}
	dn := strings.TrimSpace(entry.DN)
	if dn == "" {
		s.debugf("write skipped reason=empty-dn")
		return errors.New("LDAP cache DN is empty")
	}
	dc = strings.ToLower(strings.TrimSpace(dc))
	if dc == "" {
		dc = "unknown"
	}

	key := keyForDN(dn)
	record, foundExisting, loadErr := s.loadProjectedRecord(tx, key, dn)
	if loadErr != nil {
		return loadErr
	}
	s.prepareProjection(&record, dn, dc)
	if err := mergeProjectedAttributes(&record, dc, entry, projection); err != nil {
		return err
	}
	pruneSeenDCs(&record, dc)
	if err := writeProjectedIndexes(tx, record); err != nil {
		return err
	}
	if err := tx.SetCBORWithPayloadLimit(
		key,
		&record,
		record.ExpiresAt,
		s.CurrentPolicy().MaxRecordBytes,
	); err != nil {
		return fmt.Errorf("store merged LDAP object: %w", err)
	}
	s.debugf("write dn=%q dc=%q attrs=%d variantAttrs=%d existing=%t", dn, dc, len(record.Attributes), len(record.PerDCVariant[dc]), foundExisting)
	return nil
}

func (s *State) loadProjectedRecord(tx *persist.Transaction, key, dn string) (ObjectRecord, bool, error) {
	record := ObjectRecord{
		DN:           dn,
		UpdatedAt:    time.Now().UTC(),
		Attributes:   map[string][]string{},
		PerDCVariant: map[string]map[string][]string{},
		SeenByDC:     map[string]time.Time{},
	}
	foundExisting, err := tx.GetCBOR(key, &record)
	if err != nil {
		return ObjectRecord{}, false, fmt.Errorf("load existing LDAP object for merge: %w", err)
	}
	if foundExisting && strings.EqualFold(record.DN, dn) {
		if deleteErr := deleteRecordIndexes(tx, record); deleteErr != nil {
			return ObjectRecord{}, false, deleteErr
		}
	}
	if foundExisting && (!s.freshRecord(record) || !strings.EqualFold(record.DN, dn)) {
		record = ObjectRecord{DN: dn}
	}
	pruneStaleAttributes(&record)
	return record, foundExisting, nil
}

func (s *State) prepareProjection(record *ObjectRecord, dn, dc string) {
	if record.Attributes == nil {
		record.Attributes = map[string][]string{}
	}
	if record.AttributeExpiry == nil {
		record.AttributeExpiry = map[string]time.Time{}
	}
	if record.PerDCVariant == nil {
		record.PerDCVariant = map[string]map[string][]string{}
	}
	if record.SeenByDC == nil {
		record.SeenByDC = map[string]time.Time{}
	}

	record.DN = dn
	record.Version = recordSchemaVersion
	record.UpdatedAt = time.Now().UTC()
	record.ExpiresAt = record.UpdatedAt.Add(s.CurrentPolicy().TTL)
	record.SeenByDC[dc] = record.UpdatedAt
}

func mergeProjectedAttributes(record *ObjectRecord, dc string, entry *ldap.Entry, projection []string) error {
	if _, ok := record.PerDCVariant[dc]; !ok {
		record.PerDCVariant[dc] = map[string][]string{}
	}
	clearProjectedAttributes(record, dc, projection)
	scalarSeen := make(map[string]bool)
	membershipSeen := make(map[string]bool)
	for _, attr := range entry.Attributes {
		if attr == nil {
			continue
		}

		name := strings.ToLower(strings.TrimSpace(attr.Name))
		if name == "" {
			continue
		}
		if err := recordProjectedMembership(membershipSeen, name); err != nil {
			return err
		}
		scalarAttribute := isProjectionScalar(name)
		values := projectedAttributeValues(entry, attr, name, scalarAttribute)
		if isVariantAttribute(name) {
			record.PerDCVariant[dc][name] = values
			continue
		}
		// Preserve the current reply's value count for scalar validation.
		if scalarAttribute && scalarSeen[name] {
			values = append(record.Attributes[name], values...)
		}
		if scalarAttribute {
			scalarSeen[name] = true
		}
		record.Attributes[name] = values
		record.AttributeExpiry[name] = record.ExpiresAt
	}
	return nil
}

func recordProjectedMembership(seen map[string]bool, name string) error {
	switch name {
	case "member", "memberuid", "mssfu30memberuid", "memberof":
		if seen[name] {
			return &ldapattr.MappingError{Attribute: name, Kind: ldapattr.ErrInvalidMapping}
		}
		seen[name] = true
	}
	return nil
}

func isProjectionScalar(name string) bool {
	switch name {
	case "uidnumber", "gidnumber", "objectsid", "samaccountname", "grouptype":
		return true
	default:
		return false
	}
}

func projectedAttributeValues(entry *ldap.Entry, attr *ldap.EntryAttribute, name string, scalar bool) []string {
	values := slices.Clone(attr.Values)
	if scalar && len(values) == 0 {
		for _, raw := range attr.ByteValues {
			values = append(values, string(raw))
		}
	}
	switch name {
	case "objectguid":
		if raw := entry.GetRawAttributeValues(attr.Name); len(raw) > 0 {
			values = make([]string, 0, len(raw))
			for _, value := range raw {
				values = append(values, hex.EncodeToString(value))
			}
		}
	case "objectsid":
		if canonical := canonicalSIDs(entry.GetRawAttributeValues(attr.Name)); len(canonical) > 0 {
			values = canonical
		}
	}
	return values
}

func pruneSeenDCs(record *ObjectRecord, dc string) {
	for len(record.SeenByDC) > maxSeenDCs {
		oldest := ""
		for candidate, seen := range record.SeenByDC {
			if candidate != dc && (oldest == "" || seen.Before(record.SeenByDC[oldest])) {
				oldest = candidate
			}
		}
		delete(record.SeenByDC, oldest)
		delete(record.PerDCVariant, oldest)
	}
}

func writeProjectedIndexes(tx *persist.Transaction, record ObjectRecord) error {
	for _, index := range recordIndexes(record) {
		if strings.Contains(index, ":objectguid:") {
			if removeErr := removeDisplacedObject(tx, index, record.DN); removeErr != nil {
				return removeErr
			}
		}
		if setIndexErr := tx.SetCBORWithExpiry(index, record.DN, record.ExpiresAt); setIndexErr != nil {
			return fmt.Errorf("write LDAP object index: %w", setIndexErr)
		}
	}
	return nil
}

func recordIndexes(record ObjectRecord) []string {
	domain := DomainForDN(record.DN)
	var keys []string
	for _, attr := range []string{"samaccountname", "uidnumber", "gidnumber", "objectsid", "objectguid"} {
		if attr == "gidnumber" && len(record.Attributes["uidnumber"]) > 0 {
			continue
		}
		for _, value := range record.Attributes[attr] {
			keys = append(keys, ldapIndexPrefix+domain+":"+attr+":"+strings.ToLower(value))
		}
	}
	return keys
}

func canonicalSIDs(rawValues [][]byte) []string {
	canonical := make([]string, 0, len(rawValues))
	for _, raw := range rawValues {
		if sid := strings.TrimSpace(ldapattr.ExtractSID(string(raw))); sid != "" {
			canonical = append(canonical, sid)
		}
	}
	return canonical
}

func removeDisplacedObject(tx *persist.Transaction, index, dn string) error {
	var oldDN string
	found, err := tx.GetCBOR(index, &oldDN)
	if err != nil {
		return fmt.Errorf("look up LDAP object GUID index: %w", err)
	}
	if !found || strings.EqualFold(oldDN, dn) {
		return nil
	}
	oldKey := keyForDN(oldDN)
	var old ObjectRecord
	if _, err := tx.GetCBOR(oldKey, &old); err != nil {
		return fmt.Errorf("load displaced LDAP object: %w", err)
	}
	if err := deleteRecordIndexes(tx, old); err != nil {
		return err
	}
	if err := tx.Delete(oldKey); err != nil {
		return fmt.Errorf("remove displaced LDAP object: %w", err)
	}
	return nil
}

func deleteRecordIndexes(tx *persist.Transaction, record ObjectRecord) error {
	for _, key := range recordIndexes(record) {
		var dn string
		if found, err := tx.GetCBOR(key, &dn); err != nil {
			return fmt.Errorf("check LDAP index ownership: %w", err)
		} else if found && strings.EqualFold(dn, record.DN) {
			if err := tx.Delete(key); err != nil {
				return fmt.Errorf("delete LDAP object index: %w", err)
			}
		}
	}
	return nil
}

// DeleteRecord removes the persisted object and its index entries in one
// transaction, returning any persistence failure.
func (w Writer) DeleteRecord(dn string) error {
	return w.DeleteRecords([]string{dn})
}

// DeleteRecords removes a bounded batch and its indexes in one durable transaction.
func (w Writer) DeleteRecords(dns []string) (err error) {
	store := w.activeStore()
	defer func() { w.report(store, persist.Delete, err) }()
	if len(dns) == 0 || len(dns) > maxDeleteBatch {
		return fmt.Errorf("LDAP cache deletion requires between 1 and %d records", maxDeleteBatch)
	}
	defer w.State.InvalidateQueries()
	if store == nil {
		return persist.ErrUnavailable
	}
	updateErr := store.Update(func(tx *persist.Transaction) error {
		for _, dn := range dns {
			if err := deleteRecordByDN(tx, dn); err != nil {
				return err
			}
		}
		return nil
	})
	if updateErr != nil {
		return fmt.Errorf("delete LDAP records: %w", updateErr)
	}
	return nil
}

func deleteRecordByDN(tx *persist.Transaction, dn string) error {
	key := keyForDN(dn)
	if key == "" {
		return nil
	}
	var record ObjectRecord
	if _, err := tx.GetCBOR(key, &record); err != nil {
		return fmt.Errorf("load LDAP object for deletion: %w", err)
	}
	if err := deleteRecordIndexes(tx, record); err != nil {
		return err
	}
	if err := tx.Delete(key); err != nil {
		return fmt.Errorf("remove indexed LDAP object: %w", err)
	}
	return nil
}

// FindDN returns a case-insensitive index hint rechecked against the cached
// object. It returns an empty string on a miss or persistence error.
func (s *State) FindDN(domain, attribute, value string, metrics ...*stats.Collector) string {
	dn, _ := s.FindDNWithError(domain, attribute, value, metrics...)
	return dn
}

// FindDNWithError distinguishes an ordinary hint miss from failed persistence.
func (s *State) FindDNWithError(domain, attribute, value string, metrics ...*stats.Collector) (string, error) {
	return s.FindDNFromStore(s.ActiveStore(), domain, attribute, value, metrics...)
}

// FindDNFromStore resolves and verifies an index hint in the same store.
func (s *State) FindDNFromStore(store *persist.Store, domain, attribute, value string, metrics ...*stats.Collector) (string, error) {
	result, err := s.findDN(store, domain, attribute, value, metrics...)
	store.ReportFailure(persist.LDAPIndex, persist.Read, err)
	return result, err
}

func (s *State) findDN(store *persist.Store, domain, attribute, value string, metrics ...*stats.Collector) (string, error) {
	if store == nil {
		return "", nil
	}
	var dn string
	found, err := store.GetCBOR(ldapIndexPrefix+strings.ToLower(domain)+":"+strings.ToLower(attribute)+":"+strings.ToLower(value), &dn)
	if err != nil {
		return "", fmt.Errorf("look up LDAP index hint: %w", err)
	}
	if !found {
		return "", nil
	}
	record, found, err := s.LoadObjectRecordByDNFromStoreContext(context.Background(), store, dn, metrics...)
	if err != nil {
		return "", err
	}
	if !found {
		return "", nil
	}
	for _, candidate := range record.Attributes[strings.ToLower(attribute)] {
		if strings.EqualFold(candidate, value) {
			return dn, nil
		}
	}
	return "", nil
}

func (s *State) iterateObjectRecords(
	ctx context.Context,
	store *persist.Store,
	domain string,
	onRecord func(ObjectRecord) error,
) error {
	if ctx == nil {
		return errors.New("scan LDAP objects requires context")
	}
	if onRecord == nil {
		return errors.New("scan LDAP objects requires callback")
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return fmt.Errorf("scan LDAP objects: %w", contextErr)
	}
	if store == nil {
		s.debugf("iterate skipped reason=no-store")
		return nil
	}
	prefix := ldapObjectPrefix
	if domain != "" {
		prefix += domain + ":"
	}
	s.debugf("iterate start prefix=%q", prefix)
	policy := s.CurrentPolicy()
	var callbackErr error
	var scratch ObjectRecord
	newRecord := func() any {
		scratch = ObjectRecord{}
		return &scratch
	}
	err := store.IterateCBORPrefixContext(ctx, prefix, newRecord, func(key string, value any) error {
		rec, ok := value.(*ObjectRecord)
		if !ok || rec == nil {
			return persist.ErrCorrupt
		}
		visit, err := s.prepareScannedRecord(rec, key, domain, policy)
		if err != nil || !visit {
			return err
		}
		callbackErr = onRecord(*rec)
		return callbackErr
	})
	store.ReportFailure(persist.LDAPObject, persist.Iterate, err)
	if callbackErr != nil {
		return callbackErr
	}
	if err != nil {
		return fmt.Errorf("iterate LDAP object cache: %w", err)
	}
	return nil
}

func (s *State) prepareScannedRecord(rec *ObjectRecord, key, domain string, policy Policy) (bool, error) {
	now := time.Now()
	trimmedDN := strings.TrimSpace(rec.DN)
	recordDomain := DomainForDN(trimmedDN)
	if !equalKeyForDN(key, recordDomain, trimmedDN) || !validRecordMetadataAt(*rec, now, policy.TTL) {
		return false, persist.ErrCorrupt
	}
	if !freshRecordAt(*rec, now, policy.TTL) {
		return false, nil
	}
	pruneStaleAttributesAt(rec, now)
	s.debugf("iterate read dn=%q attrs=%d seenByDC=%d", rec.DN, len(rec.Attributes), len(rec.SeenByDC))
	if domain == "" {
		return true, nil
	}
	// Storage keys trim the DN; the scope check historically used the raw DN.
	if trimmedDN != rec.DN {
		recordDomain = DomainForDN(rec.DN)
	}
	return strings.EqualFold(recordDomain, domain), nil
}

func (s *State) freshRecord(record ObjectRecord) bool {
	return freshRecordAt(record, time.Now(), s.CurrentPolicy().TTL)
}

func freshRecordAt(record ObjectRecord, now time.Time, ttl time.Duration) bool {
	return record.Version == recordSchemaVersion && !record.UpdatedAt.IsZero() && !record.UpdatedAt.After(now) && record.ExpiresAt.After(now) && record.ExpiresAt.After(record.UpdatedAt) && !record.ExpiresAt.After(record.UpdatedAt.Add(ttl))
}

func (s *State) validRecordMetadata(record ObjectRecord) bool {
	return validRecordMetadataAt(record, time.Now(), s.CurrentPolicy().TTL)
}

func validRecordMetadataAt(record ObjectRecord, now time.Time, ttl time.Duration) bool {
	if record.Version == recordSchemaVersion && (record.UpdatedAt.IsZero() || record.UpdatedAt.After(now) ||
		record.ExpiresAt.IsZero() || !record.ExpiresAt.After(record.UpdatedAt) ||
		record.ExpiresAt.After(record.UpdatedAt.Add(ttl))) {
		return false
	}
	for _, expiry := range record.AttributeExpiry {
		if expiry.After(record.ExpiresAt) {
			return false
		}
	}
	return true
}

func pruneStaleAttributes(record *ObjectRecord) {
	pruneStaleAttributesAt(record, time.Now())
}

func pruneStaleAttributesAt(record *ObjectRecord, now time.Time) {
	for name := range record.Attributes {
		expiry := record.AttributeExpiry[name]
		if expiry.IsZero() || expiry.After(record.ExpiresAt) || !now.Before(expiry) {
			delete(record.Attributes, name)
			delete(record.AttributeExpiry, name)
		}
	}
}
