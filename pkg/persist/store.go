// Package persist stores cached CBOR values in bbolt, with optional expiry,
// transactional updates, and runtime-owned failure counters.
package persist

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// DefaultBadgerDir is kept for backward compatibility with existing configs and
// logs. The bbolt-backed store will create/open a DB file under this directory.
const DefaultBadgerDir = "/var/lib/adbind/db"

// CacheFilename is the CBOR cache file created when opening a directory.
const CacheFilename = "adbind-cbor-v1.db"

const (
	bucketKV          = "kv-cbor-v1"
	legacyBucketKV    = "kv"
	cacheDirMode      = 0o750
	cacheFileMode     = 0o600
	boltOpenTimeout   = time.Second
	pruneInterval     = time.Minute
	pruneBatchLimit   = 128
	expiryHeaderBytes = 8
	stackKeyBufSize   = 128
)

//nolint:gochecknoglobals // Immutable bucket name bytes shared across read/write transactions.
var (
	bucketKVBytes       = []byte(bucketKV)
	legacyBucketKVBytes = []byte(legacyBucketKV)
)

// ErrIncompatibleFormat indicates that an explicit path names a legacy cache.
var ErrIncompatibleFormat = errors.New("incompatible persistent cache format")

// Store is a bbolt-backed cache with expiry-aware reads and background pruning.
type Store struct {
	db         *bolt.DB
	health     *HealthTracker
	path       string
	stop       chan struct{}
	wg         sync.WaitGroup
	closeOnce  sync.Once
	closeErr   error
	pruneAfter []byte
	writeMu    sync.Mutex
	revision   atomic.Uint64
	readCache  storeReadCache
}

// Owner manages the active persistent cache for one application runtime.
// Its zero value has no active store.
type Owner struct {
	logger *logging.Logger

	mu    sync.RWMutex
	store *Store
}

// NewOwner constructs a cache owner that borrows logger.
func NewOwner(logger *logging.Logger) *Owner {
	return &Owner{logger: logger}
}

// Open opens and publishes the owner's store, using DefaultBadgerDir
// if dir is empty. If already initialized, it returns the existing store regardless of dir.
func (o *Owner) Open(dir string, opts ...OpenOption) (*Store, error) {
	if o == nil {
		return nil, ErrUnavailable
	}
	if dir == "" {
		dir = DefaultBadgerDir
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	if o.store != nil {
		return o.store, nil
	}

	store, err := Open(o.logger, dir, opts...)
	if err != nil {
		return nil, err
	}
	o.store = store
	return store, nil
}

// Active returns the current store, or nil if persistence is disabled or closed.
// The returned store may be retired by a concurrent Close.
func (o *Owner) Active() *Store {
	if o == nil {
		return nil
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.store
}

// Close retires the active store and allows the owner to be reopened.
func (o *Owner) Close() error {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.store == nil {
		return nil
	}
	err := o.store.Close()
	o.store = nil
	return err
}

// OpenOption configures a store before it starts maintenance.
type OpenOption func(*Store)

// WithHealth shares the runtime's diagnostics with a store.
func WithHealth(health *HealthTracker) OpenOption {
	return func(store *Store) { store.health = health }
}

// ReportFailure reports a failure associated with this store. An absent store
// has no associated tracker; callers reporting unavailability use their owner.
func (s *Store) ReportFailure(area Area, operation Operation, err error) {
	if s != nil {
		s.health.ReportFailure(area, operation, err)
	}
}

// Open opens or creates a cache and starts its expiry pruner. Paths ending in
// .db or .bolt name the database file; other paths name its directory.
func Open(appLogger *logging.Logger, dir string, opts ...OpenOption) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("database path is required")
	}

	// Preserve the old contract: callers pass a directory (DefaultBadgerDir).
	// If the provided path looks like a file, use it directly.
	pathOrDir := strings.TrimSpace(dir)
	var dbPath string
	if before, ok := strings.CutSuffix(pathOrDir, string(os.PathSeparator)); ok {
		pathOrDir = before
	}
	if ext := strings.ToLower(filepath.Ext(pathOrDir)); ext == ".db" || ext == ".bolt" {
		dbPath = pathOrDir
	} else {
		dbPath = filepath.Join(pathOrDir, CacheFilename)
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve database path %s: %w", dbPath, err)
	}
	if mkdirErr := os.MkdirAll(filepath.Dir(absPath), cacheDirMode); mkdirErr != nil {
		return nil, fmt.Errorf("failed to create database directory %s: %w", filepath.Dir(absPath), mkdirErr)
	}

	db, err := bolt.Open(absPath, cacheFileMode, &bolt.Options{Timeout: boltOpenTimeout})
	if err != nil {
		return nil, fmt.Errorf("failed to open bbolt db %s: %w", absPath, err)
	}
	if err := db.Update(initRecordBucket); err != nil {
		return nil, errors.Join(fmt.Errorf("failed to initialize bbolt cache: %w", err), db.Close())
	}

	store := &Store{db: db, path: absPath, stop: make(chan struct{})}
	for _, opt := range opts {
		if opt != nil {
			opt(store)
		}
	}
	if store.health == nil {
		store.health = &HealthTracker{logger: appLogger}
	}
	store.wg.Add(1)
	go store.pruneLoop()
	return store, nil
}

func (s *Store) pruneLoop() {
	defer s.wg.Done()
	defer func() {
		if recovered := recover(); recovered != nil {
			s.ReportFailure(StoreMaintenance, Prune, fmt.Errorf("cache prune loop panicked: %v", recovered))
		}
	}()
	ticker := time.NewTicker(pruneInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			_, err := s.PruneExpired(pruneBatchLimit)
			s.ReportFailure(StoreMaintenance, Prune, err)
		}
	}
}

func initRecordBucket(tx *bolt.Tx) error {
	if tx.Bucket(legacyBucketKVBytes) != nil {
		return ErrIncompatibleFormat
	}
	if _, err := tx.CreateBucketIfNotExists(bucketKVBytes); err != nil {
		return fmt.Errorf("create cache record bucket: %w", err)
	}
	return nil
}

// Close stops background pruning and closes the database. Repeated calls
// return the original close result, and closing a nil Store is a no-op.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		close(s.stop)
		s.wg.Wait()
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
		s.revision.Add(1)
		s.readCache.invalidate(true)
		defer s.revision.Add(1)
		s.closeErr = s.db.Close()
	})
	return s.closeErr
}

// Revision fences derived readers. Odd revisions mean a write is in progress;
// equal even revisions bracket a read with no intervening write or close.
func (s *Store) Revision() uint64 {
	if s == nil {
		return 0
	}
	return s.revision.Load()
}

func (s *Store) update(fn func(*bolt.Tx) error) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.updateLocked(fn)
}

func (s *Store) updateLocked(fn func(*bolt.Tx) error) error {
	s.revision.Add(1)
	s.readCache.invalidate(false)
	defer s.revision.Add(1)
	if err := s.db.Update(fn); err != nil {
		return fmt.Errorf("update cache database: %w", err)
	}
	return nil
}

// Dir returns the absolute database file path, not its containing directory.
// It returns an empty string for a nil Store.
func (s *Store) Dir() string {
	if s == nil {
		return ""
	}
	return s.path
}

func encodeValue(expiry time.Time, payload []byte) []byte {
	b := make([]byte, expiryHeaderBytes+len(payload))
	var exp uint64
	if !expiry.IsZero() {
		exp = uint64(expiry.UTC().UnixNano())
	}
	binary.BigEndian.PutUint64(b[:expiryHeaderBytes], exp)
	copy(b[expiryHeaderBytes:], payload)
	return b
}

func decodeValue(v []byte) (time.Time, []byte) {
	// The bytes store signed Unix nanoseconds in big-endian order; zero
	// is the existing no-expiry marker.
	if len(v) < expiryHeaderBytes {
		// Defensive fallback: treat as legacy/no-expiry payload.
		return time.Time{}, v
	}
	expNanos := int64(binary.BigEndian.Uint64(v[:expiryHeaderBytes])) //nolint:gosec // Preserves the signed UnixNano encoding used by encodeValue.
	if expNanos == 0 {
		return time.Time{}, v[expiryHeaderBytes:]
	}
	return time.Unix(0, expNanos).UTC(), v[expiryHeaderBytes:]
}

func isExpired(expiry time.Time) bool {
	return !expiry.IsZero() && time.Now().UTC().After(expiry)
}

func isExpiredAt(expiry, now time.Time) bool {
	return !expiry.IsZero() && now.After(expiry)
}

// SetCBOR replaces key with a CBOR value that does not expire.
// It does nothing on a nil or uninitialized Store.
func (s *Store) SetCBOR(key string, value any) error {
	if s == nil || s.db == nil {
		return nil
	}
	body, err := marshalCacheRecord(value)
	if err != nil {
		return fmt.Errorf("encode cache record: %w", err)
	}
	return s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKVBytes)
		if b == nil {
			return ErrUnavailable
		}
		var keyBuf [stackKeyBufSize]byte
		return b.Put(appendKeyBytes(keyBuf[:0], key), encodeValue(time.Time{}, body))
	})
}

// SetCBORWithExpiry marshals value and replaces key with an expiring record.
// A zero expiry means no expiration; an elapsed expiry causes deletion instead.
// It does nothing on a nil or uninitialized Store.
func (s *Store) SetCBORWithExpiry(key string, value any, expiry time.Time) error {
	if s == nil || s.db == nil {
		return nil
	}
	if isExpired(expiry) {
		return s.Delete(key)
	}
	body, err := marshalCacheRecord(value)
	if err != nil {
		return fmt.Errorf("encode expiring cache record: %w", err)
	}
	return s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKVBytes)
		if b == nil {
			return ErrUnavailable
		}
		var keyBuf [stackKeyBufSize]byte
		return b.Put(appendKeyBytes(keyBuf[:0], key), encodeValue(expiry, body))
	})
}

// GetCBOR decodes a live record into out. It returns false and no error for a
// missing or expired key or an uninitialized Store, and wraps ErrCorrupt on decode failure.
func (s *Store) GetCBOR(key string, out any) (bool, error) {
	if s == nil || s.db == nil {
		return false, nil
	}
	revBefore := s.revision.Load()
	cached, state := s.readCache.lookup(revBefore, key)
	switch state {
	case readCacheHit:
		if isExpired(cached.expiry) {
			return false, nil
		}
		if err := cacheDecoder.Unmarshal(cached.body, out); err != nil {
			return false, fmt.Errorf("%w: %w", ErrCorrupt, err)
		}
		return true, nil
	case readCacheAbsent:
		return false, nil
	case readCacheMiss:
	}
	return s.getCBORFromDB(revBefore, key, out)
}

func (s *Store) getCBORFromDB(revBefore uint64, key string, out any) (bool, error) {
	tx, err := s.db.Begin(false)
	if err != nil {
		return false, fmt.Errorf("read cache record: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	b := tx.Bucket(bucketKVBytes)
	if b == nil {
		return false, fmt.Errorf("read cache record: %w", ErrUnavailable)
	}
	var keyBuf [stackKeyBufSize]byte
	keyBytes := appendKeyBytes(keyBuf[:0], key)
	v := b.Get(keyBytes)
	if v == nil {
		if revBefore%2 == 0 && s.revision.Load() == revBefore {
			s.readCache.putMissing(revBefore, key)
		}
		return false, nil
	}
	expiry, body := decodeValue(v)
	if isExpired(expiry) {
		if revBefore%2 == 0 && s.revision.Load() == revBefore {
			s.readCache.putMissing(revBefore, key)
		}
		return false, nil
	}
	if err := cacheDecoder.Unmarshal(body, out); err != nil {
		return false, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	if revBefore%2 == 0 && s.revision.Load() == revBefore {
		s.readCache.put(revBefore, key, expiry, body)
	}
	return true, nil
}

func appendKeyBytes(buf []byte, key string) []byte {
	if len(key) <= cap(buf) {
		return append(buf, key...)
	}
	return []byte(key)
}

// Delete removes key if present. It does nothing on a nil or uninitialized Store.
func (s *Store) Delete(key string) error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKVBytes)
		if b == nil {
			return ErrUnavailable
		}
		return b.Delete([]byte(key))
	})
}

// DeletePrefix removes keys with the given byte prefix in one write transaction,
// including expired records. An empty prefix selects all keys.
func (s *Store) DeletePrefix(prefix string) error {
	if s == nil || s.db == nil {
		return nil
	}
	prefixBytes := []byte(prefix)
	return s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKVBytes)
		if b == nil {
			return ErrUnavailable
		}
		c := b.Cursor()
		for k, _ := c.Seek(prefixBytes); k != nil && bytes.HasPrefix(k, prefixBytes); k, _ = c.Next() {
			if err := c.Delete(); err != nil {
				return fmt.Errorf("delete matching cache record: %w", err)
			}
		}
		return nil
	})
}

// IterateCBORPrefix returns errors for corruption and failed callbacks.
// Callbacks run outside read transactions and may precede a later failure;
// callers promising complete results must discard them when an error is returned.
func (s *Store) IterateCBORPrefix(prefix string, dstFactory func() any, onItem func(key string, value any) error) error {
	return s.IterateCBORPrefixContext(context.Background(), prefix, dstFactory, onItem)
}

func scanContextErr(ctx context.Context) error {
	if ctx == nil {
		return errors.New("scan cache records requires context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("scan cache records: %w", err)
	}
	return nil
}

const cacheScanPageSize = 128

type cacheScanItem struct {
	key       string
	bodyStart int
	bodyEnd   int
}

type cacheScan struct {
	prefix   []byte
	after    []byte
	items    []cacheScanItem
	bodySlab []byte
}

func (scan *cacheScan) readPage(ctx context.Context, tx *bolt.Tx) ([]cacheScanItem, bool, error) {
	bucket := tx.Bucket(bucketKVBytes)
	if bucket == nil {
		return nil, false, ErrUnavailable
	}
	start := scan.prefix
	if scan.after != nil {
		start = scan.after
	}
	cursor := bucket.Cursor()
	if cap(scan.items) < cacheScanPageSize {
		scan.items = make([]cacheScanItem, 0, cacheScanPageSize)
	} else {
		scan.items = scan.items[:0]
	}
	scan.bodySlab = scan.bodySlab[:0]
	now := time.Now().UTC()
	examined := 0
	key, value := cursor.Seek(start)
	for ; key != nil && bytes.HasPrefix(key, scan.prefix) && examined < cacheScanPageSize; key, value = cursor.Next() {
		if err := scanContextErr(ctx); err != nil {
			return nil, false, err
		}
		if scan.after != nil && bytes.Equal(key, scan.after) {
			continue
		}
		scan.after = append(scan.after[:0], key...)
		examined++
		expiry, body := decodeValue(value)
		if !isExpiredAt(expiry, now) {
			bodyStart := len(scan.bodySlab)
			scan.bodySlab = append(scan.bodySlab, body...)
			scan.items = append(scan.items, cacheScanItem{key: string(key), bodyStart: bodyStart, bodyEnd: len(scan.bodySlab)})
		}
	}
	return scan.items, key == nil || !bytes.HasPrefix(key, scan.prefix), nil
}

func deliverCachePage(ctx context.Context, items []cacheScanItem, bodySlab []byte, dstFactory func() any, onItem func(string, any) error) error {
	for _, item := range items {
		if err := scanContextErr(ctx); err != nil {
			return err
		}
		obj := dstFactory()
		if err := cacheDecoder.Unmarshal(bodySlab[item.bodyStart:item.bodyEnd], obj); err != nil {
			return fmt.Errorf("%w: %w", ErrCorrupt, err)
		}
		if err := onItem(item.key, obj); err != nil {
			return err
		}
		if err := scanContextErr(ctx); err != nil {
			return err
		}
	}
	return nil
}

// IterateCBORPrefixContext checks cancellation between transactions and records.
func (s *Store) IterateCBORPrefixContext(ctx context.Context, prefix string, dstFactory func() any, onItem func(key string, value any) error) error {
	if err := scanContextErr(ctx); err != nil {
		return err
	}
	if dstFactory == nil || onItem == nil {
		return errors.New("scan cache records requires destination factory and item callback")
	}
	if s == nil || s.db == nil {
		return nil
	}
	scan := cacheScan{prefix: []byte(prefix)}
	for {
		if err := scanContextErr(ctx); err != nil {
			return err
		}
		var items []cacheScanItem
		var exhausted bool
		if err := s.db.View(func(tx *bolt.Tx) error {
			var err error
			items, exhausted, err = scan.readPage(ctx, tx)
			return err
		}); err != nil {
			return fmt.Errorf("read cache scan page: %w", err)
		}

		if err := deliverCachePage(ctx, items, scan.bodySlab, dstFactory, onItem); err != nil {
			return err
		}
		if exhausted {
			return scanContextErr(ctx)
		}
	}
}

// CountPrefix counts unexpired records whose keys have the given byte prefix,
// without decoding their CBOR payloads.
func (s *Store) CountPrefix(prefix string) (int, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	prefixBytes := []byte(prefix)
	now := time.Now().UTC()
	count := 0
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKVBytes)
		if b == nil {
			return ErrUnavailable
		}
		c := b.Cursor()
		for k, v := c.Seek(prefixBytes); k != nil && bytes.HasPrefix(k, prefixBytes); k, v = c.Next() {
			expiry, _ := decodeValue(v)
			if isExpiredAt(expiry, now) {
				continue
			}
			count++
		}
		return nil
	})
	if err != nil {
		return count, fmt.Errorf("count live cache records: %w", err)
	}
	return count, nil
}

// Transaction is the writable cache view passed to an Update callback.
// It is valid only for the duration of that callback.
type Transaction struct{ tx *bolt.Tx }

func (tx *Transaction) bucket() (*bolt.Bucket, error) {
	if tx == nil || tx.tx == nil {
		return nil, ErrUnavailable
	}
	b := tx.tx.Bucket(bucketKVBytes)
	if b == nil {
		return nil, ErrUnavailable
	}
	return b, nil
}

// Update runs update in a serialized write transaction. A callback error rolls
// back all changes; the callback must use the supplied Transaction for writes.
func (s *Store) Update(update func(*Transaction) error) error {
	if s == nil || s.db == nil {
		return ErrUnavailable
	}
	if update == nil {
		return errors.New("cache transaction callback is nil")
	}
	return s.update(func(tx *bolt.Tx) error {
		if tx.Bucket(bucketKVBytes) == nil {
			return ErrUnavailable
		}
		return update(&Transaction{tx})
	})
}

// GetCBOR decodes a live record from the transaction's view, including changes
// made in the same transaction. Missing and expired records are cache misses.
func (tx *Transaction) GetCBOR(key string, out any) (bool, error) {
	b, err := tx.bucket()
	if err != nil {
		return false, err
	}
	value := b.Get([]byte(key))
	if value == nil {
		return false, nil
	}
	expiry, body := decodeValue(value)
	if isExpired(expiry) {
		return false, nil
	}
	if err := cacheDecoder.Unmarshal(body, out); err != nil {
		return false, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	return true, nil
}

// SetCBORWithExpiry replaces key in the transaction. Zero expiry means no
// expiration; an already-expired record is stored but hidden from reads.
func (tx *Transaction) SetCBORWithExpiry(key string, value any, expiry time.Time) error {
	return tx.setCBORWithExpiry(key, value, expiry, 0)
}

// SetCBORWithPayloadLimit rejects values larger than maxBytes after encoding,
// excluding the expiry envelope. A zero limit disables the check.
func (tx *Transaction) SetCBORWithPayloadLimit(key string, value any, expiry time.Time, maxBytes int) error {
	return tx.setCBORWithExpiry(key, value, expiry, maxBytes)
}

func (tx *Transaction) setCBORWithExpiry(key string, value any, expiry time.Time, maxBytes int) error {
	b, err := tx.bucket()
	if err != nil {
		return err
	}
	body, err := marshalCacheRecord(value)
	if err != nil {
		return fmt.Errorf("encode transactional cache record: %w", err)
	}
	if maxBytes > 0 && len(body) > maxBytes {
		return fmt.Errorf("encoded cache record exceeds %d-byte payload limit", maxBytes)
	}
	if err := b.Put([]byte(key), encodeValue(expiry, body)); err != nil {
		return fmt.Errorf("write transactional cache record: %w", err)
	}
	return nil
}

// Delete removes key, if present, from the transaction's view.
func (tx *Transaction) Delete(key string) error {
	b, err := tx.bucket()
	if err != nil {
		return err
	}
	if err := b.Delete([]byte(key)); err != nil {
		return fmt.Errorf("delete transactional cache record: %w", err)
	}
	return nil
}

type cacheEntry struct {
	key    []byte
	size   int
	expiry time.Time
}

// EnforceLimits removes expired records under prefix, then evicts records in
// ascending expiry order until both positive limits are met. The byte limit
// includes keys and encoded values; an individually oversized live record is an error.
func (tx *Transaction) EnforceLimits(prefix string, maxEntries, maxBytes int) error {
	if maxEntries <= 0 || maxBytes <= 0 {
		return errors.New("invalid cache limits")
	}
	b, err := tx.bucket()
	if err != nil {
		return err
	}
	prefixBytes := []byte(prefix)
	now := time.Now().UTC()
	var entries []cacheEntry
	total := 0
	cursor := b.Cursor()
	for key, value := cursor.Seek(prefixBytes); key != nil && bytes.HasPrefix(key, prefixBytes); key, value = cursor.Next() {
		expiry, _ := decodeValue(value)
		if isExpiredAt(expiry, now) {
			if err := cursor.Delete(); err != nil {
				return fmt.Errorf("remove expired record while enforcing cache limits: %w", err)
			}
			continue
		}
		size := len(key) + len(value)
		if size > maxBytes {
			return errors.New("cache record exceeds byte limit")
		}
		entries = append(entries, cacheEntry{key: bytes.Clone(key), size: size, expiry: expiry})
		total += size
	}
	return evictOldest(b, entries, total, maxEntries, maxBytes)
}

func evictOldest(b *bolt.Bucket, entries []cacheEntry, total, maxEntries, maxBytes int) error {
	if len(entries) <= maxEntries && total <= maxBytes {
		return nil
	}
	slices.SortFunc(entries, func(left, right cacheEntry) int { return left.expiry.Compare(right.expiry) })
	for i, entry := range entries {
		if len(entries)-i <= maxEntries && total <= maxBytes {
			break
		}
		if err := b.Delete(entry.key); err != nil {
			return fmt.Errorf("delete evicted cache record: %w", err)
		}
		total -= entry.size
	}
	return nil
}

// SetCBORBounded writes key and enforces limits on prefix in a single transaction.
// Use a prefix matching key to include the new record in the limits.
func (s *Store) SetCBORBounded(key, prefix string, value any, expiry time.Time, maxEntries, maxBytes int) error {
	return s.Update(func(tx *Transaction) error {
		if err := tx.SetCBORWithExpiry(key, value, expiry); err != nil {
			return err
		}
		return tx.EnforceLimits(prefix, maxEntries, maxBytes)
	})
}

// PruneExpired examines up to limit keys, resuming the scan from the last
// batch, and deletes expired records it finds. A nonpositive limit does no work.
func (s *Store) PruneExpired(limit int) (int, error) {
	if limit <= 0 {
		return 0, nil
	}
	if s == nil || s.db == nil {
		return 0, ErrUnavailable
	}
	removed := 0
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	var expired [][]byte
	err := s.db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(bucketKVBytes)
		if bucket == nil {
			return ErrUnavailable
		}
		expired = s.findExpired(bucket.Cursor(), limit)
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("scan for expired cache records: %w", err)
	}
	if len(expired) == 0 {
		return 0, nil
	}
	err = s.updateLocked(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(bucketKVBytes)
		if bucket == nil {
			return ErrUnavailable
		}
		for _, key := range expired {
			if deleteErr := bucket.Delete(key); deleteErr != nil {
				return fmt.Errorf("prune expired cache record: %w", deleteErr)
			}
			removed++
		}
		return nil
	})
	return removed, err
}

func (s *Store) findExpired(cursor *bolt.Cursor, limit int) [][]byte {
	key, value := cursor.First()
	if s.pruneAfter != nil {
		key, value = cursor.Seek(s.pruneAfter)
		if bytes.Equal(key, s.pruneAfter) {
			key, value = cursor.Next()
		}
	}
	now := time.Now().UTC()
	var expired [][]byte
	for examined := 0; key != nil && examined < limit; examined++ {
		s.pruneAfter = append(s.pruneAfter[:0], key...)
		expiry, _ := decodeValue(value)
		if isExpiredAt(expiry, now) {
			expired = append(expired, bytes.Clone(key))
		}
		key, value = cursor.Next()
	}
	if key == nil {
		s.pruneAfter = nil
	}
	return expired
}
