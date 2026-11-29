//go:build !windows

package netutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/otuschhoff/adbind/ad/compat/keytab"
)

// ValidateOwnedParents rejects writable or redirected ancestors. A trusted
// sticky directory permits private, unprivileged test instances under /tmp.
func ValidateOwnedParents(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("owned input path must be absolute")
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect owned input ancestor: %w", err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !ok ||
			stat.Uid != 0 && int64(stat.Uid) != int64(os.Geteuid()) ||
			info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("owned input requires trusted real directory ancestors: %s (%s)", dir, info.Mode())
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

func openControlledInput(path string) (*os.File, error) {
	return openOwnedInput(path, 0o640)
}

func openTrustedInput(path string) (*os.File, error) {
	return openOwnedInput(path, 0o644)
}

func openRootControlledInput(path string) (*os.File, error) {
	if err := ValidateRootControlledParents(path); err != nil {
		return nil, err
	}
	file, err := openTrustedInput(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return nil, errors.Join(errors.New("join identity must be owned by root"), file.Close())
	}
	return file, nil
}

func openRootPrivateInput(path string) (*os.File, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("administrative private-file reads require root")
	}
	if err := ValidateRootControlledParents(path); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open root private input: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || stat.Nlink != 1 {
		return nil, errors.Join(errors.New("administrative keytab must be a private non-linked regular file"), file.Close())
	}
	return file, nil
}

// ValidateRootControlledParents requires an absolute path whose ancestors
// are real, root-owned directories. Group- or other-writable directories
// must have the sticky bit set. It does not check the file itself.
func ValidateRootControlledParents(path string) error {
	if err := ValidateOwnedParents(path); err != nil {
		return err
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("inspect root-controlled ancestor: %w", err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return errors.New("join identity directory ancestry must be controlled by root")
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

func openOwnedInput(path string, permissions os.FileMode) (*os.File, error) {
	if err := ValidateOwnedParents(path); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open controlled input: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm()&^permissions != 0 || !ok || stat.Nlink != 1 ||
		stat.Uid != 0 && int64(stat.Uid) != int64(os.Geteuid()) {
		return nil, errors.Join(errors.New("controlled input must be an owned regular file without excessive permissions"), file.Close())
	}
	return file, nil
}

func openRegularInput(path string) (*os.File, error) {
	// Unlike controlled reads this API permits symlinks. Do not acquire a
	// controlling terminal or block if an untrusted path resolves to a device.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, fmt.Errorf("open regular input: %w", &os.PathError{Op: "open", Path: path, Err: err})
	}
	return os.NewFile(uintptr(fd), path), nil
}

// OpenPrivateInput opens a single-link regular file owned by the effective
// user, rejects a final symlink or any group or other permission bits, and
// leaves closing the read-only file to the caller.
func OpenPrivateInput(path string) (*os.File, error) {
	file, err := keytab.OpenPrivateInput(path)
	if err != nil {
		return nil, fmt.Errorf("open private input: %w", err)
	}
	return file, nil
}
