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
	// ErrCCacheUnsafe indicates an unsafe cache file or parent path.
	ErrCCacheUnsafe = errors.New("kerberos FILE cache destination is unsafe")
	// ErrCCachePublish indicates that no cache change could be published.
	ErrCCachePublish = errors.New("kerberos FILE cache publication failed")
	// ErrCCachePrincipalMismatch indicates that the cache has a different primary principal.
	ErrCCachePrincipalMismatch = errors.New("kerberos FILE cache primary principal mismatch")
	// ErrCCacheInvalid indicates malformed or unsupported existing cache contents.
	ErrCCacheInvalid = errors.New("kerberos FILE cache contents are malformed or unsupported")
	// ErrCCacheConflict indicates a busy SDK writer lock or a changed destination.
	ErrCCacheConflict = errors.New("kerberos FILE cache update conflict")
	// ErrCCachePolicy indicates an unknown write policy.
	ErrCCachePolicy = errors.New("unknown kerberos FILE cache write policy")
)

// CCacheWritePolicy determines whether an existing FILE cache may be changed.
type CCacheWritePolicy uint8

const (
	// CCacheCreateOnly is the zero-value policy and never replaces an existing path.
	CCacheCreateOnly CCacheWritePolicy = iota
	// CCacheCreateOrMerge creates or merges the lease's TGT into a same-principal cache.
	CCacheCreateOrMerge
	// CCacheReplace requires an existing same-principal cache and discards all
	// its entries in favor of the original password-acquired TGT.
	CCacheReplace
)

// CCacheWriteResult reports the outcome of a successful FILE cache write.
// The zero value indicates no successful operation.
type CCacheWriteResult uint8

const (
	// CCacheCreated indicates a new cache was published.
	CCacheCreated CCacheWriteResult = iota + 1
	// CCacheUpdated indicates an existing cache was atomically replaced.
	CCacheUpdated
	// CCacheUnchanged indicates merge retained the existing cache byte-for-byte.
	CCacheUnchanged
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
	_, err := lease.SaveTGTWithPolicy(ctx, destination, CCacheCreateOnly)
	return err
}

// SaveTGTWithPolicy persists the original password-acquired TGT without network I/O.
// For merge or replacement, callers must exclude non-cooperating writers for
// the duration of the operation. SDK updates use a nonblocking Linux directory
// flock and report contention or detected interference as ErrCCacheConflict.
// Pass a resolved absolute FILE destination on a local filesystem. On error
// the result is zero and this operation has not published a change.
func (lease *Lease) SaveTGTWithPolicy(
	ctx context.Context, destination string, policy CCacheWritePolicy,
) (CCacheWriteResult, error) {
	if policy > CCacheReplace {
		return 0, ErrCCachePolicy
	}
	if lease == nil || lease.released.Load() {
		return 0, ErrClosed
	}
	if !fileCCacheSupported || !lease.password || lease.value == nil {
		return 0, ErrCCacheUnsupported
	}
	path, err := absoluteFileCache(destination)
	if err != nil {
		return 0, err
	}
	work, finish, err := lease.owner.begin(ctx)
	if err != nil {
		return 0, err
	}
	defer finish()
	held, err := lease.value.Retain()
	if err != nil {
		return 0, ErrClosed
	}
	defer held.Release()
	data, expires, err := held.MarshalInitialTGT()
	if errors.Is(err, ErrExpired) {
		return 0, ErrExpired
	}
	if err != nil {
		return 0, ErrCCacheUnsupported
	}
	defer clear(data)
	return writeLeaseCCache(work, path, cacheWrite{data: data, policy: policy}, func(publish func() error) error {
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

type cacheWrite struct {
	data   []byte
	policy CCacheWritePolicy
}
