//go:build !windows

package servicelog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func openRead(path string, directory bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrUnsafe
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open filesystem root for log query: %w", err)
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if path == "/" {
		parts = nil
	}
	for i, part := range parts {
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
		if i < len(parts)-1 || directory {
			flags |= unix.O_DIRECTORY
		}
		next, openErr := unix.Openat(fd, part, flags, 0)
		closeErr := unix.Close(fd)
		if openErr != nil {
			return nil, fmt.Errorf("open log path component: %w", errors.Join(openErr, closeErr))
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close parent log directory: %w", errors.Join(closeErr, unix.Close(next)))
		}
		fd = next
	}
	file := os.NewFile(uintptr(fd), path)
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return nil, fmt.Errorf("inspect opened log path: %w", errors.Join(err, file.Close()))
	}
	if directory && info.Mode&unix.S_IFMT != unix.S_IFDIR ||
		!directory && (info.Mode&unix.S_IFMT != unix.S_IFREG || info.Nlink != 1) {
		return nil, errors.Join(ErrUnsafe, file.Close())
	}
	return file, nil
}
