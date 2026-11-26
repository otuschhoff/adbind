//go:build !windows

package ldapcert

import (
	"errors"
	"fmt"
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
		return fmt.Errorf("create certificate state directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect certificate state directory: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 || !ok || int64(stat.Uid) != int64(os.Geteuid()) {
		return errors.New("certificate state must be a private owned directory (0700), not a symlink")
	}
	return nil
}

func privateFile(path string, create bool) (*os.File, error) {
	if !create {
		file, err := netutil.OpenPrivateInput(path)
		if err != nil {
			return nil, fmt.Errorf("open certificate private input: %w", err)
		}
		return file, nil
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL | syscall.O_NOFOLLOW
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("open certificate private file directory: %w", err)
	}
	file, err := root.OpenFile(filepath.Base(path), flags, 0o600)
	closeErr := root.Close()
	if err != nil {
		return nil, fmt.Errorf("create certificate private file: %w", errors.Join(err, closeErr))
	}
	if closeErr != nil {
		return nil, errors.Join(closeErr, file.Close())
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !ok || int64(stat.Uid) != int64(os.Geteuid()) {
		return nil, errors.Join(errors.New("TLS private-key input must be an owned private regular file"), file.Close())
	}
	return file, nil
}
