//go:build !windows

package main

import (
	"errors"
	"fmt"
	"net"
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
		return err
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	if err := netutil.ValidateOwnedParents(filepath.Join(path, "owned")); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm() != 0700 || !ok || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("instance directory must be an owned real private directory (0700)")
	}
	return nil
}

func lockLinuxInstance(path string) (*os.File, error) {
	if err := privateLinuxDirectory(path); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(path, "instance.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return nil, errors.Join(errors.New("instance lock must be an owned private regular file (0600)"), file.Close())
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(fmt.Errorf("instance is already owned or cannot be locked: %w", err), file.Close())
	}
	return file, nil
}

func linuxWinbindListener(path string, activatedListener net.Listener) (net.Listener, bool, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, false, errors.New("winbind socket requires a clean absolute path")
	}
	if activatedListener != nil {
		listener := activatedListener
		if listener.Addr().Network() != "unix" || listener.Addr().String() != path {
			return nil, false, errors.Join(errors.New("activated winbind socket does not match socket_path"), listener.Close())
		}
		return listener, true, nil
	}
	if err := netutil.ValidateOwnedParents(path); err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, false, err
	}
	if err := netutil.ValidateOwnedParents(path); err != nil {
		return nil, false, err
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return nil, false, errors.Join(errors.New("winbind socket path already exists; refuse duplicate or stale ownership"), err)
	}
	owned, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, false, err
	}
	// Access matches the systemd socket contract; the parent remains owned and
	// non-writable by clients. No sudo, chown or stale-socket deletion is used.
	if err := os.Chmod(path, 0666); err != nil {
		return nil, false, errors.Join(err, owned.Close())
	}
	return owned, false, nil
}
