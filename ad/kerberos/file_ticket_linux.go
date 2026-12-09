package kerberos

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/gokrb5/v8/credentials"
)

func appendFileTicket(ctx context.Context, path string, export *credentials.CCache, commit func(func() error) error) error {
	dir, err := openCCacheParent(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dir) }()
	name := filepath.Base(path)
	file, closeFile, err := openLockedCCache(ctx, dir, name, true)
	if err != nil {
		return err
	}
	defer closeFile()
	original, stamp, err := readLockedCCache(file, dir, name)
	defer clear(original)
	if err != nil {
		return err
	}
	return appendLockedFileTicket(file, dir, name, stamp, original, export, commit)
}

const ccacheVersionV4 = 4

func appendLockedFileTicket(file *os.File, dir int, name string, stamp unix.Stat_t, original []byte,
	export *credentials.CCache, commit func(func() error) error,
) error {
	var existing credentials.CCache
	defer clearCCacheUpdate(&existing)
	if original[1] != ccacheVersionV4 {
		return ErrCCacheUnsupported
	}
	if !decodeWritableCCache(original, &existing) {
		return ErrCCacheInvalid
	}
	if !sameCCachePrincipal(existing.DefaultPrincipal, export.DefaultPrincipal) {
		return ErrCCachePrincipalMismatch
	}
	incoming := export.Credentials[0]
	if !sameCCachePrincipal(incoming.Client, existing.DefaultPrincipal) {
		return ErrCCachePrincipalMismatch
	}
	offset, _ := existing.KDCTimeOffset()
	now := time.Now().Add(offset)
	if hasEquivalentFileTicket(&existing, incoming, now) {
		return commit(func() error { return verifyCCacheDestination(dir, name, stamp) })
	}
	record, err := marshalV4Record(existing, incoming)
	defer clear(record)
	if err != nil {
		return err
	}
	if len(original)+len(record) > maxCCacheUpdateBytes {
		return ErrCapacity
	}
	return commit(func() error {
		if _, ok := credential.UsableFileTicket(incoming, time.Now().Add(offset)); !ok {
			return ErrCCacheInvalid
		}
		if err := verifyCCacheDestination(dir, name, stamp); err != nil {
			return err
		}
		return appendCCacheRecord(file, stamp.Size, record)
	})
}

func hasEquivalentFileTicket(cache *credentials.CCache, incoming *credentials.Credential, now time.Time) bool {
	for _, entry := range cache.Credentials {
		if !sameCCachePrincipal(entry.Client, incoming.Client) || !sameCCachePrincipal(entry.Server, incoming.Server) {
			continue
		}
		if _, ok := credential.UsableFileTicket(entry, now); ok &&
			(bytes.Equal(entry.Ticket, incoming.Ticket) || !entry.EndTime.Before(incoming.EndTime) ||
				fresherCCacheTGT(entry, incoming)) {
			return true
		}
	}
	return false
}

// Use the backend's v4 encoder for both the prefix and the single record.
func marshalV4Record(cache credentials.CCache, entry *credentials.Credential) ([]byte, error) {
	cache.Credentials = nil
	prefix, err := cache.Marshal()
	if err != nil {
		return nil, ErrCCacheInvalid
	}
	cache.Credentials = []*credentials.Credential{entry}
	body, err := cache.Marshal()
	if err != nil || len(body) <= len(prefix) || !bytes.HasPrefix(body, prefix) {
		clear(body)
		return nil, ErrCCacheInvalid
	}
	return body[len(prefix):], nil
}

func appendCCacheRecord(file *os.File, end int64, record []byte) error {
	n, err := file.WriteAt(record, end)
	if err == nil && n == len(record) && file.Sync() == nil {
		return nil
	}
	if n > 0 && (file.Truncate(end) != nil || file.Sync() != nil) {
		return errors.Join(ErrCCachePublish, ErrCCacheIntegrity)
	}
	return ErrCCachePublish
}
