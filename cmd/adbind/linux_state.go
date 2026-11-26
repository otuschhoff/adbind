//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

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
	file, err := os.OpenFile(filepath.Join(path, "instance.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open instance lock: %w", err)
	}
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
	return int64(owner) == int64(effective)
}
