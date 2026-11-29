//go:build !windows

package join

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func lockJoinArtifact(path string) (*os.File, error) {
	file, err := openJoinLock(path)
	if err != nil {
		return nil, fmt.Errorf("open join artifact lock: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || int64(stat.Uid) != int64(os.Geteuid()) || stat.Nlink != 1 {
		return nil, errors.Join(errors.New("join lock requires an owned private non-linked regular file"), file.Close())
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(errors.New("another join/SPN operation owns an artifact"), file.Close())
	}
	return file, nil
}

func syncJoinDirectory(path string) error {
	dir, err := openJoinSyncDirectory(path)
	if err != nil {
		return fmt.Errorf("open join recovery directory for sync: %w", err)
	}
	return errors.Join(dir.Sync(), dir.Close())
}
