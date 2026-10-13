//go:build !windows

package join

import (
	"errors"
	"os"
	"syscall"
)

func artifactOwner(info os.FileInfo) (int, int, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 {
		return 0, 0, errors.New("artifact requires a non-linked Unix file")
	}
	return int(stat.Uid), int(stat.Gid), nil
}

func preserveArtifactOwner(candidate *os.File, path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Nlink != 1 {
		return errors.New("artifact destination must be a non-linked regular file")
	}
	if stat.Uid == uint32(os.Geteuid()) && stat.Gid == uint32(os.Getegid()) {
		return nil
	}
	return candidate.Chown(int(stat.Uid), int(stat.Gid))
}
