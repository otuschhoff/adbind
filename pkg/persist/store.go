package persist

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

// DefaultBadgerDir is kept for backward compatibility with existing configs and
// logs. The bbolt-backed store will create/open a DB file under this directory.
const DefaultBadgerDir = "/var/lib/adbind/db"

const defaultBoltFilename = "adbind.db"

var bucketKV = []byte("kv")

type Store struct {
	db   *bolt.DB
	path string
}

var (
	globalMu    sync.RWMutex
	globalStore *Store
)

func InitializeGlobal(dir string) (*Store, error) {
	if dir == "" {
		dir = DefaultBadgerDir
	}

	globalMu.Lock()
	defer globalMu.Unlock()

	if globalStore != nil {
		return globalStore, nil
	}

	store, err := Open(dir)
	if err != nil {
		return nil, err
	}
	globalStore = store
	return store, nil
}

func Global() *Store {
	globalMu.RLock()
	defer globalMu.RUnlock()
	return globalStore
}

func CloseGlobal() error {
	globalMu.Lock()
	defer globalMu.Unlock()
	if globalStore == nil {
		return nil
	}
	err := globalStore.Close()
	globalStore = nil
	return err
}

func Open(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("database path is required")
	}

	// Preserve the old contract: callers pass a directory (DefaultBadgerDir).
	// If the provided path looks like a file, use it directly.
	pathOrDir := strings.TrimSpace(dir)
	var dbPath string
	if strings.HasSuffix(pathOrDir, string(os.PathSeparator)) {
		pathOrDir = strings.TrimSuffix(pathOrDir, string(os.PathSeparator))
	}
	if ext := strings.ToLower(filepath.Ext(pathOrDir)); ext == ".db" || ext == ".bolt" {
		dbPath = pathOrDir
	} else {
		dbPath = filepath.Join(pathOrDir, defaultBoltFilename)
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve database path %s: %w", dbPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0755); err != nil {
		return nil, fmt.Errorf("failed to create database directory %s: %w", filepath.Dir(absPath), err)
	}

	db, err := bolt.Open(absPath, 0600, &bolt.Options{Timeout: 1 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("failed to open bbolt db %s: %w", absPath, err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, cErr := tx.CreateBucketIfNotExists(bucketKV)
		return cErr
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to initialize bbolt buckets: %w", err)
	}

	return &Store{db: db, path: absPath}, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) Dir() string {
	if s == nil {
		return ""
	}
	return s.path
}

func encodeValue(expiry time.Time, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	var exp uint64
	if !expiry.IsZero() {
		exp = uint64(expiry.UTC().UnixNano())
	}
	binary.BigEndian.PutUint64(b[:8], exp)
	copy(b[8:], payload)
	return b
}

func decodeValue(v []byte) (time.Time, []byte) {
	if len(v) < 8 {
		// Defensive fallback: treat as legacy/no-expiry payload.
		return time.Time{}, v
	}
	expNanos := binary.BigEndian.Uint64(v[:8])
	if expNanos == 0 {
		return time.Time{}, v[8:]
	}
	return time.Unix(0, int64(expNanos)).UTC(), v[8:]
}

func isExpired(expiry time.Time) bool {
	return !expiry.IsZero() && time.Now().UTC().After(expiry)
}

func (s *Store) SetJSON(key string, value any) error {
	if s == nil || s.db == nil {
		return nil
	}
	body, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("failed to marshal value for key %s: %w", key, err)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKV)
		if b == nil {
			return fmt.Errorf("persist bucket missing")
		}
		return b.Put([]byte(key), encodeValue(time.Time{}, body))
	})
}

func (s *Store) SetJSONWithExpiry(key string, value any, expiry time.Time) error {
	if s == nil || s.db == nil {
		return nil
	}
	body, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("failed to marshal value for key %s: %w", key, err)
	}
	if isExpired(expiry) {
		return s.Delete(key)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKV)
		if b == nil {
			return fmt.Errorf("persist bucket missing")
		}
		return b.Put([]byte(key), encodeValue(expiry, body))
	})
}

func (s *Store) GetJSON(key string, out any) (bool, error) {
	if s == nil || s.db == nil {
		return false, nil
	}
	var payload []byte
	found := false
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKV)
		if b == nil {
			return fmt.Errorf("persist bucket missing")
		}
		v := b.Get([]byte(key))
		if v == nil {
			return nil
		}
		expiry, body := decodeValue(v)
		if isExpired(expiry) {
			_ = b.Delete([]byte(key))
			return nil
		}
		payload = append([]byte(nil), body...)
		found = true
		return nil
	})
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	if err := json.Unmarshal(payload, out); err != nil {
		return false, fmt.Errorf("failed to unmarshal key %s: %w", key, err)
	}
	return true, nil
}

func (s *Store) Delete(key string) error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKV)
		if b == nil {
			return nil
		}
		return b.Delete([]byte(key))
	})
}

func (s *Store) DeletePrefix(prefix string) error {
	if s == nil || s.db == nil {
		return nil
	}
	prefixBytes := []byte(prefix)
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKV)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, _ := c.Seek(prefixBytes); k != nil && bytes.HasPrefix(k, prefixBytes); k, _ = c.Next() {
			if err := c.Delete(); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) IterateJSONPrefix(prefix string, dstFactory func() any, onItem func(key string, value any) error) error {
	if s == nil || s.db == nil {
		return nil
	}
	prefixBytes := []byte(prefix)
	type kv struct {
		key  string
		body []byte
	}
	items := make([]kv, 0)

	// Use a short Update transaction to prune expired entries while copying out
	// unexpired payload bytes. Unmarshal + callbacks happen outside the txn.
	if err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKV)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.Seek(prefixBytes); k != nil && bytes.HasPrefix(k, prefixBytes); k, v = c.Next() {
			expiry, body := decodeValue(v)
			if isExpired(expiry) {
				_ = c.Delete()
				continue
			}
			items = append(items, kv{key: string(k), body: append([]byte(nil), body...)})
		}
		return nil
	}); err != nil {
		return err
	}

	for _, it := range items {
		obj := dstFactory()
		if err := json.Unmarshal(it.body, obj); err != nil {
			continue
		}
		if err := onItem(it.key, obj); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) CountPrefix(prefix string) (int, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	prefixBytes := []byte(prefix)
	count := 0
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKV)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.Seek(prefixBytes); k != nil && bytes.HasPrefix(k, prefixBytes); k, v = c.Next() {
			expiry, _ := decodeValue(v)
			if isExpired(expiry) {
				continue
			}
			count++
		}
		return nil
	})
	return count, err
}
