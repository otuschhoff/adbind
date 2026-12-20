//go:build !windows

package adbind

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func privateLinuxDirectory(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("instance directory must be a clean absolute path")
	}
	if err := netutil.ValidateOwnedParents(path); err != nil {
		return fmt.Errorf("validate instance directory parents: %w", err)
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return fmt.Errorf("create private instance directory: %w", err)
	}
	if err := netutil.ValidateOwnedParents(filepath.Join(path, "owned")); err != nil {
		return fmt.Errorf("validate instance directory ownership: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat instance directory: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm() != 0o700 || !ok || !sameLinuxUID(stat.Uid, os.Geteuid()) {
		return errors.New("instance directory must be an owned real private directory (0700)")
	}
	return nil
}

func lockLinuxInstance(path string) (*os.File, error) {
	if err := privateLinuxDirectory(path); err != nil {
		return nil, err
	}
	dir, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open instance directory: %w", err)
	}
	var directory unix.Stat_t
	if statErr := unix.Fstat(dir, &directory); statErr != nil {
		return nil, errors.Join(fmt.Errorf("stat open instance directory: %w", statErr), unix.Close(dir))
	}
	if directory.Mode&0o777 != 0o700 || !sameLinuxUID(directory.Uid, os.Geteuid()) {
		return nil, errors.Join(errors.New("instance directory must be an owned real private directory (0700)"), unix.Close(dir))
	}
	const lockName = "instance.lock"
	fd, err := unix.Openat(dir, lockName, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0o600)
	closeErr := unix.Close(dir)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open instance lock: %w", err), closeErr)
	}
	if closeErr != nil {
		return nil, errors.Join(fmt.Errorf("close instance directory: %w", closeErr), unix.Close(fd))
	}
	file := os.NewFile(uintptr(fd), filepath.Join(path, lockName))
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !ok || !sameLinuxUID(stat.Uid, os.Geteuid()) || stat.Nlink != 1 {
		return nil, errors.Join(errors.New("instance lock must be an owned private regular file (0600)"), file.Close())
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(fmt.Errorf("instance is already owned or cannot be locked: %w", err), file.Close())
	}
	return file, nil
}

func sameLinuxUID(owner uint32, effective int) bool {
	return effective >= 0 && uint64(owner) == uint64(effective)
}
