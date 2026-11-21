//go:build !windows

package fileguard

import (
	"errors"
	"os"
	"syscall"
)

func openPrivateInput(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- Caller-selected input; enforce private-file policy on the opened handle.
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original open error for compatibility callers.
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	uid := uint32(os.Geteuid()) // #nosec G115 -- Recover the kernel's unsigned uid_t bit pattern, also on 32-bit platforms.
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !ok || stat.Nlink != 1 || stat.Uid != uid {
		return nil, errors.Join(errors.New("private input must be an owned private regular file"), file.Close())
	}
	return file, nil
}
