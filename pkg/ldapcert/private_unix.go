//go:build !windows

package ldapcert

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func privateDirectory(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("certificate state directory must be absolute")
	}
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 || !ok || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("certificate state must be a private owned directory (0700), not a symlink")
	}
	return nil
}

func privateFile(path string, create bool) (*os.File, error) {
	if !create {
		return netutil.OpenPrivateInput(path)
	}
	flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if create {
		flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL | syscall.O_NOFOLLOW
	}
	file, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !ok || stat.Uid != uint32(os.Geteuid()) {
		return nil, errors.Join(errors.New("TLS private-key input must be an owned private regular file"), file.Close())
	}
	return file, nil
}
