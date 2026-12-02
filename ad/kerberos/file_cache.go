package kerberos

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"
)

var (
	// ErrCCacheDestination indicates an invalid or unresolved FILE cache name.
	ErrCCacheDestination = errors.New("kerberos FILE cache destination cannot be resolved")
	// ErrCCacheUnsupported indicates an unsupported platform, source, or snapshot.
	ErrCCacheUnsupported = errors.New("kerberos FILE cache operation unsupported")
	// ErrCCacheExists indicates that the SDK refused to replace an existing entry.
	ErrCCacheExists = errors.New("kerberos FILE cache destination already exists; update unsupported")
	// ErrCCacheUnsafe indicates that the cache parent path is not trusted.
	ErrCCacheUnsafe = errors.New("kerberos FILE cache parent path is unsafe")
	// ErrCCachePublish indicates that no new cache could be published.
	ErrCCachePublish = errors.New("kerberos FILE cache publication failed")
)

func absoluteFileCache(name string) (string, error) {
	path, err := cachePath(name)
	if err != nil || strings.ContainsRune(path, 0) || path == "/" || path != filepath.Clean(path) {
		return "", ErrCCacheDestination
	}
	return path, nil
}

// ResolveFileCCache returns an absolute Linux FILE cache path without opening
// the cache. It selects a nonempty override, then nonempty KRB5CCNAME, then a
// configured default. Use the result as Options.CCache or with SaveTGT.
func ResolveFileCCache(override string) (string, error) {
	return resolveFileCCache(override)
}

// SaveTGT explicitly creates a Linux FILE cache from the original password TGT.
// It never acquires or renews credentials and never replaces an existing path.
// The caller decides whether a successful protected bind warrants saving.
func (lease *Lease) SaveTGT(ctx context.Context, destination string) error {
	if lease == nil || lease.released.Load() {
		return ErrClosed
	}
	if !fileCCacheSupported || !lease.password || lease.value == nil {
		return ErrCCacheUnsupported
	}
	path, err := absoluteFileCache(destination)
	if err != nil {
		return err
	}
	work, finish, err := lease.owner.begin(ctx)
	if err != nil {
		return err
	}
	defer finish()
	held, err := lease.value.Retain()
	if err != nil {
		return ErrClosed
	}
	defer held.Release()
	data, expires, err := held.MarshalInitialTGT()
	if errors.Is(err, ErrExpired) {
		return ErrExpired
	}
	if err != nil {
		return ErrCCacheUnsupported
	}
	defer clear(data)
	return stageFileCCache(work, path, data, func(publish func() error) error {
		lease.publishMu.Lock()
		defer lease.publishMu.Unlock()
		lease.owner.mu.Lock()
		defer lease.owner.mu.Unlock()
		switch {
		case lease.released.Load() || lease.owner.closed:
			return ErrClosed
		case lease.owner.generation != lease.generation:
			return ErrCredentialsChanged
		case !time.Now().Before(expires):
			return ErrExpired
		}
		if err := work.Err(); err != nil {
			return err //nolint:wrapcheck // Preserve the exact context error.
		}
		return publish()
	})
}
