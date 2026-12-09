package kerberos

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type ccacheInode struct{ dev, ino uint64 }

type ccacheGuard struct {
	done    chan struct{}
	strayFD int
}

var ccacheGuards = struct { //nolint:gochecknoglobals // POSIX record locks are process-wide, not owner-scoped.
	sync.Mutex
	active map[ccacheInode]*ccacheGuard
	drain  <-chan struct{}
}{active: make(map[ccacheInode]*ccacheGuard)}

func inodeOf(st unix.Stat_t) ccacheInode { return ccacheInode{st.Dev, st.Ino} }

// Serialize open/close as well as locking: closing even an unlocked descriptor
// for the same inode releases this process's POSIX record locks.
func openLockedCCache(ctx context.Context, dir int, name string, write bool) (*os.File, func(), error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err //nolint:wrapcheck // Preserve the exact context error.
		}
		ccacheGuards.Lock()
		file, closeFile, wait, err := reserveCCacheDescriptor(dir, name, write)
		ccacheGuards.Unlock()
		if wait != nil {
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, nil, ctx.Err() //nolint:wrapcheck // Preserve the exact context error.
			}
		}
		if err != nil {
			return nil, nil, err
		}
		if err := lockCCache(ctx, int(file.Fd()), write); err != nil {
			closeFile()
			return nil, nil, err
		}
		return file, closeFile, nil
	}
}

// Called with the registry locked; no waiting on the filesystem record lock here.
func reserveCCacheDescriptor(dir int, name string, write bool) (*os.File, func(), <-chan struct{}, error) {
	// Bound outstanding descriptors even if an external process repeatedly
	// replaces paths while another inode is guarded.
	if ccacheGuards.drain != nil {
		return nil, nil, ccacheGuards.drain, nil
	}
	var before unix.Stat_t
	if err := unix.Fstatat(dir, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, nil, nil, fs.ErrNotExist
		}
		return nil, nil, nil, ErrCCachePublish
	}
	if !privateCCacheFile(before) {
		return nil, nil, nil, ErrCCacheUnsafe
	}
	id := inodeOf(before)
	if guard := ccacheGuards.active[id]; guard != nil {
		return nil, nil, guard.done, nil
	}
	flags := unix.O_RDONLY
	if write {
		flags = unix.O_RDWR
	}
	fd, err := unix.Openat(dir, name, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, nil, ccacheUpdateOpenError(err)
	}
	var actual unix.Stat_t
	if unix.Fstat(fd, &actual) != nil {
		_ = unix.Close(fd)
		return nil, nil, nil, ErrCCachePublish
	}
	if inodeOf(actual) != id {
		// A path replacement raced open. Let the active holder close the
		// unexpected descriptor after it is done with its lock.
		if guard := ccacheGuards.active[inodeOf(actual)]; guard != nil {
			guard.strayFD = fd
			ccacheGuards.drain = guard.done
		} else {
			_ = unix.Close(fd)
		}
		return nil, nil, nil, ErrCCacheConflict
	}
	file := os.NewFile(uintptr(fd), name)
	guard := &ccacheGuard{done: make(chan struct{}), strayFD: -1}
	ccacheGuards.active[id] = guard
	return file, func() {
		ccacheGuards.Lock()
		defer ccacheGuards.Unlock()
		_ = file.Close()
		if guard.strayFD >= 0 {
			_ = unix.Close(guard.strayFD)
			ccacheGuards.drain = nil
		}
		delete(ccacheGuards.active, id)
		close(guard.done)
	}, nil, nil
}

const ccacheLockPollInterval = 10 * time.Millisecond

func lockCCache(ctx context.Context, fd int, write bool) error {
	lock := unix.Flock_t{Type: unix.F_RDLCK, Whence: io.SeekStart}
	if write {
		lock.Type = unix.F_WRLCK
	}
	ticker := time.NewTicker(ccacheLockPollInterval)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err //nolint:wrapcheck // Preserve the exact context error.
		}
		err := unix.FcntlFlock(uintptr(fd), unix.F_SETLK, &lock)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, unix.EACCES), errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EINTR):
			select {
			case <-ticker.C:
			case <-ctx.Done():
				return ctx.Err() //nolint:wrapcheck // Preserve the exact context error.
			}
		default:
			return ErrCCachePublish
		}
	}
}

func readLockedCCache(file *os.File, dir int, name string) ([]byte, unix.Stat_t, error) {
	var stamp unix.Stat_t
	if unix.Fstat(int(file.Fd()), &stamp) != nil {
		return nil, stamp, ErrCCachePublish
	}
	if !privateCCacheFile(stamp) {
		return nil, stamp, ErrCCacheUnsafe
	}
	if stamp.Size < 2 || stamp.Size > maxCCacheUpdateBytes {
		return nil, stamp, ErrCCacheInvalid
	}
	data, err := io.ReadAll(io.LimitReader(file, maxCCacheUpdateBytes+1))
	if err != nil || int64(len(data)) != stamp.Size {
		clear(data)
		return nil, stamp, ErrCCachePublish
	}
	if err := verifyCCacheDestination(dir, name, stamp); err != nil {
		clear(data)
		return nil, stamp, err
	}
	return data, stamp, nil
}

func readFileCCache(ctx context.Context, path string) ([]byte, error) {
	dir, err := openCCacheParent(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dir) }()
	name := filepath.Base(path)
	file, closeFile, err := openLockedCCache(ctx, dir, name, false)
	if err != nil {
		return nil, err
	}
	defer closeFile()
	body, _, err := readLockedCCache(file, dir, name)
	return body, err
}
