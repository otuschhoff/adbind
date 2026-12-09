package kerberos

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/flags"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const maxCCacheUpdateBytes = 4 << 20

func updateFileCCache(
	ctx context.Context, parent int, name string, request cacheWrite, commit func(func() error) error,
) (CCacheWriteResult, error) {
	dir, err := unix.Openat(parent, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, ErrCCachePublish
	}
	defer func() { _ = unix.Close(dir) }() // Closing also releases the lock.
	if lockErr := unix.Flock(dir, unix.LOCK_EX|unix.LOCK_NB); lockErr != nil {
		if errors.Is(lockErr, unix.EWOULDBLOCK) || errors.Is(lockErr, unix.EINTR) {
			return 0, ErrCCacheConflict
		}
		return 0, ErrCCachePublish
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return 0, ctxErr //nolint:wrapcheck // Preserve the exact context error.
	}
	return updateLockedCCache(ctx, dir, name, request, commit)
}

func updateLockedCCache(
	ctx context.Context, dir int, name string, request cacheWrite, commit func(func() error) error,
) (CCacheWriteResult, error) {
	// Atomic replacement never writes through the existing descriptor.
	// A shared lock excludes appenders and also supports owner-read-only files.
	file, closeFile, err := openLockedCCache(ctx, dir, name, request.inPlace)
	if errors.Is(err, fs.ErrNotExist) {
		return createMissingCCache(dir, name, request, commit)
	}
	if err != nil {
		return 0, err
	}
	defer closeFile()
	original, stamp, err := readLockedCCache(file, dir, name)
	defer clear(original)
	if err != nil {
		return 0, err
	}
	merged, usableUntil, err := prepareCCacheUpdate(original, request)
	if err != nil {
		return 0, err
	}
	defer clear(merged)
	return publishCCacheUpdate(file, dir, name, stamp, original, merged, usableUntil, request.inPlace, commit)
}

func publishCCacheUpdate(file *os.File, dir int, name string, stamp unix.Stat_t, original, merged []byte,
	usableUntil time.Time, inPlace bool, commit func(func() error) error,
) (CCacheWriteResult, error) {
	if merged == nil {
		if err := commit(func() error { return verifyCCacheDestination(dir, name, stamp) }); err != nil {
			return 0, err
		}
		return CCacheUnchanged, nil
	}
	checkedCommit := func(publish func() error) error {
		return commit(func() error {
			if !usableUntil.IsZero() && !time.Now().Before(usableUntil) {
				return ErrExpired
			}
			return publish()
		})
	}
	var err error
	if inPlace {
		err = checkedCommit(func() error {
			if verifyErr := verifyCCacheDestination(dir, name, stamp); verifyErr != nil {
				return verifyErr
			}
			return rewriteCCache(file, original, merged)
		})
	} else {
		err = publishFileCCache(dir, name, merged, checkedCommit, &stamp)
	}
	if err != nil {
		return 0, err
	}
	return CCacheUpdated, nil
}

func createMissingCCache(
	dir int, name string, request cacheWrite, commit func(func() error) error,
) (CCacheWriteResult, error) {
	if request.policy == CCacheReplace {
		return 0, fs.ErrNotExist
	}
	err := publishFileCCache(dir, name, request.data, commit, nil)
	if errors.Is(err, ErrCCacheExists) {
		return 0, ErrCCacheConflict
	}
	if err != nil {
		return 0, err
	}
	return CCacheCreated, nil
}

func rewriteCCache(file *os.File, original, replacement []byte) error {
	write := func(data []byte) bool {
		n, err := file.WriteAt(data, 0)
		return err == nil && n == len(data) && file.Truncate(int64(n)) == nil && file.Sync() == nil
	}
	if write(replacement) {
		return nil
	}
	if !write(original) {
		return errors.Join(ErrCCachePublish, ErrCCacheIntegrity)
	}
	return ErrCCachePublish
}

func ccacheUpdateOpenError(err error) error {
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return ErrCCacheConflict
	}
	if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
		return observe.WithReason(ErrCCachePublish, "permission_denied") //nolint:wrapcheck // Preserve ErrCCachePublish with a redacted observation reason.
	}
	return ErrCCachePublish
}

func privateCCacheFile(stamp unix.Stat_t) bool {
	uid := uint32(os.Geteuid()) // #nosec G115 -- Preserve the unsigned uid_t bit pattern.
	return stamp.Mode&unix.S_IFMT == unix.S_IFREG && stamp.Mode&0o7177 == 0 &&
		stamp.Uid == uid && stamp.Nlink == 1
}

func verifyCCacheDestination(dir int, name string, stamp unix.Stat_t) error {
	var current unix.Stat_t
	if unix.Fstatat(dir, name, &current, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameCCacheFile(stamp, current) {
		return ErrCCacheConflict
	}
	return nil
}

func sameCCacheFile(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size &&
		a.Ctim == b.Ctim && a.Mtim == b.Mtim && a.Mode == b.Mode && a.Uid == b.Uid && a.Nlink == b.Nlink
}

// A nil output means merge can leave the destination byte-for-byte unchanged.
func prepareCCacheUpdate(original []byte, request cacheWrite) ([]byte, time.Time, error) {
	var existing, initial credentials.CCache
	defer clearCCacheUpdate(&existing)
	defer clearCCacheUpdate(&initial)
	if !decodeWritableCCache(original, &existing) {
		return nil, time.Time{}, ErrCCacheInvalid
	}
	if initial.Unmarshal(request.data) != nil || len(initial.Credentials) != 1 {
		return nil, time.Time{}, ErrCCacheUnsupported
	}
	if !sameCCachePrincipal(existing.DefaultPrincipal, initial.DefaultPrincipal) {
		return nil, time.Time{}, ErrCCachePrincipalMismatch
	}
	tgt := initial.Credentials[0]
	if !isHomeTGT(initial.DefaultPrincipal, tgt) {
		return nil, time.Time{}, ErrCCacheUnsupported
	}
	if request.policy == CCacheReplace {
		return bytes.Clone(request.data), time.Time{}, nil
	}
	return mergeExistingCCache(&existing, tgt)
}

func mergeExistingCCache(existing *credentials.CCache, tgt *credentials.Credential) ([]byte, time.Time, error) {
	for _, entry := range existing.Credentials {
		if sameCCachePrincipal(entry.Server, tgt.Server) && !sameCCachePrincipal(entry.Client, tgt.Client) {
			// A FILE consumer may select the first TGT by server alone.
			return nil, time.Time{}, ErrCCacheInvalid
		}
	}
	offset, _ := existing.KDCTimeOffset()
	now := time.Now().Add(offset)
	matches, keep := selectCCacheTGT(existing, tgt, now)
	if matches == 1 && keep != tgt {
		return nil, time.Time{}, nil
	}
	if keep == tgt && !usableCCacheTGT(tgt, now) {
		if !now.Before(tgt.EndTime) {
			return nil, time.Time{}, ErrExpired
		}
		return nil, time.Time{}, ErrCCacheInvalid
	}
	// Shallow-copy the container, not the credential bytes. The separately
	// owned decoded snapshots are erased after encoding, including removed entries.
	merged := *existing
	merged.Credentials = mergeCCacheEntries(existing.Credentials, tgt, keep)
	data, err := merged.Marshal()
	if err != nil || len(data) > maxCCacheUpdateBytes {
		clear(data)
		return nil, time.Time{}, ErrCCacheInvalid
	}
	return data, keep.EndTime.Add(-offset), nil
}

func decodeWritableCCache(data []byte, cache *credentials.CCache) bool {
	if len(data) < 2 || (data[1] != 3 && data[1] != 4) || cache.Unmarshal(data) != nil {
		return false
	}
	if cache.DefaultPrincipal.Realm == "" || len(cache.DefaultPrincipal.PrincipalName.NameString) == 0 {
		return false
	}
	encoded, err := cache.Marshal()
	defer clear(encoded)
	if err != nil || !bytes.Equal(data, encoded) {
		return false
	}
	for _, entry := range cache.Credentials {
		if !validCCacheRecord(cache.DefaultPrincipal, entry) {
			return false
		}
	}
	return true
}

func validCCacheRecord(primary credentials.Principal, entry *credentials.Credential) bool {
	names := entry.Server.PrincipalName.NameString
	if entry.Server.Realm == "X-CACHECONF:" {
		return (len(names) == 2 || len(names) == 3) && names[0] == "krb5_ccache_conf_data"
	}
	var ticket messages.Ticket
	if len(entry.Key.KeyValue) == 0 || ticket.Unmarshal(entry.Ticket) != nil {
		return false
	}
	return !isHomeTGT(primary, entry) ||
		sameCCachePrincipal(entry.Server, credentials.Principal{Realm: ticket.Realm, PrincipalName: ticket.SName})
}

func clearCCacheUpdate(cache *credentials.CCache) {
	for _, entry := range cache.Credentials {
		clear(entry.Key.KeyValue)
		clear(entry.Ticket)
		clear(entry.SecondTicket)
		for _, data := range entry.AuthData {
			clear(data.ADData)
		}
	}
}

func isHomeTGT(primary credentials.Principal, entry *credentials.Credential) bool {
	names := entry.Server.PrincipalName.NameString
	return sameCCachePrincipal(entry.Client, primary) && entry.Server.Realm == primary.Realm &&
		len(names) == 2 && names[0] == "krbtgt" && names[1] == primary.Realm
}

func selectCCacheTGT(
	cache *credentials.CCache, incoming *credentials.Credential, now time.Time,
) (int, *credentials.Credential) {
	count, keep := 0, incoming
	for _, entry := range cache.Credentials {
		if !sameCCachePrincipal(entry.Client, incoming.Client) || !sameCCachePrincipal(entry.Server, incoming.Server) {
			continue
		}
		count++
		if usableCCacheTGT(entry, now) && (!usableCCacheTGT(keep, now) || !fresherCCacheTGT(keep, entry)) {
			keep = entry
		}
	}
	return count, keep
}

func usableCCacheTGT(entry *credentials.Credential, now time.Time) bool {
	enctype, err := crypto.GetEtype(entry.Key.KeyType)
	if err != nil || len(entry.Key.KeyValue) != enctype.GetKeyByteSize() {
		return false
	}
	return !now.Before(ccacheStart(entry)) && now.Before(entry.EndTime) &&
		!entry.IsSKey && !types.IsFlagSet(&entry.TicketFlags, flags.Invalid)
}

func ccacheStart(entry *credentials.Credential) time.Time {
	if entry.StartTime.IsZero() || entry.StartTime.Equal(time.Unix(0, 0)) {
		return entry.AuthTime
	}
	return entry.StartTime
}

func fresherCCacheTGT(a, b *credentials.Credential) bool {
	aStart, bStart := ccacheStart(a), ccacheStart(b)
	return aStart.After(bStart) || (aStart.Equal(bStart) && a.EndTime.After(b.EndTime))
}

func mergeCCacheEntries(entries []*credentials.Credential, match, keep *credentials.Credential) []*credentials.Credential {
	result := make([]*credentials.Credential, 0, len(entries)+1)
	inserted := false
	for _, entry := range entries {
		if !sameCCachePrincipal(entry.Client, match.Client) || !sameCCachePrincipal(entry.Server, match.Server) {
			result = append(result, entry)
			continue
		}
		if !inserted {
			result = append(result, keep)
			inserted = true
		}
	}
	if !inserted {
		result = append(result, keep)
	}
	return result
}
