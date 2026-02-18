package persist

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/dgraph-io/badger/v4"
	"github.com/dgraph-io/badger/v4/options"
)

const DefaultBadgerDir = "/var/lib/adbind/db"

type Store struct {
	db  *badger.DB
	dir string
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
	if dir == "" {
		return nil, fmt.Errorf("badger directory is required")
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create badger directory %s: %w", dir, err)
	}

	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve badger directory %s: %w", dir, err)
	}

	opts := badger.DefaultOptions(absDir)
	// Badger compaction can show up as steady CPU even with low foreground request rates.
	// Prefer lower background CPU usage over maximum throughput.
	opts = opts.WithNumCompactors(2)
	opts = opts.WithCompression(options.None)
	opts.Logger = nil
	db, err := badger.Open(opts)
	if err != nil {
		return nil, fmt.Errorf("failed to open badger db %s: %w", absDir, err)
	}
	return &Store{db: db, dir: absDir}, nil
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
	return s.dir
}

func (s *Store) SetJSON(key string, value any) error {
	if s == nil || s.db == nil {
		return nil
	}
	body, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("failed to marshal value for key %s: %w", key, err)
	}
	return s.db.Update(func(txn *badger.Txn) error {
		return txn.Set([]byte(key), body)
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
	ttl := time.Until(expiry)
	if ttl <= 0 {
		return s.Delete(key)
	}
	return s.db.Update(func(txn *badger.Txn) error {
		entry := badger.NewEntry([]byte(key), body).WithTTL(ttl)
		return txn.SetEntry(entry)
	})
}

func (s *Store) GetJSON(key string, out any) (bool, error) {
	if s == nil || s.db == nil {
		return false, nil
	}
	var payload []byte
	err := s.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get([]byte(key))
		if err != nil {
			return err
		}
		return item.Value(func(v []byte) error {
			payload = append([]byte(nil), v...)
			return nil
		})
	})
	if err != nil {
		if err == badger.ErrKeyNotFound {
			return false, nil
		}
		return false, err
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
	return s.db.Update(func(txn *badger.Txn) error {
		return txn.Delete([]byte(key))
	})
}

func (s *Store) DeletePrefix(prefix string) error {
	if s == nil || s.db == nil {
		return nil
	}
	prefixBytes := []byte(prefix)
	return s.db.Update(func(txn *badger.Txn) error {
		iterOpts := badger.DefaultIteratorOptions
		iterOpts.PrefetchValues = false
		it := txn.NewIterator(iterOpts)
		defer it.Close()
		for it.Seek(prefixBytes); it.ValidForPrefix(prefixBytes); it.Next() {
			if err := txn.Delete(it.Item().KeyCopy(nil)); err != nil {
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
	return s.db.View(func(txn *badger.Txn) error {
		iterOpts := badger.DefaultIteratorOptions
		iterOpts.PrefetchValues = true
		it := txn.NewIterator(iterOpts)
		defer it.Close()

		for it.Seek(prefixBytes); it.ValidForPrefix(prefixBytes); it.Next() {
			item := it.Item()
			var payload []byte
			if err := item.Value(func(v []byte) error {
				payload = append([]byte(nil), v...)
				return nil
			}); err != nil {
				return err
			}
			obj := dstFactory()
			if err := json.Unmarshal(payload, obj); err != nil {
				continue
			}
			if err := onItem(string(item.Key()), obj); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) CountPrefix(prefix string) (int, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	prefixBytes := []byte(prefix)
	count := 0
	err := s.db.View(func(txn *badger.Txn) error {
		iterOpts := badger.DefaultIteratorOptions
		iterOpts.PrefetchValues = false
		it := txn.NewIterator(iterOpts)
		defer it.Close()

		for it.Seek(prefixBytes); it.ValidForPrefix(prefixBytes); it.Next() {
			count++
		}
		return nil
	})
	return count, err
}
