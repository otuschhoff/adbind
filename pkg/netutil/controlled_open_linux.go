package netutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func openUnderCheckedParents(path string, rootOnly bool) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("owned input path must be absolute")
	}
	parent, leaf := filepath.Split(path)
	if leaf == "" || leaf == "." || leaf == ".." {
		return nil, &os.PathError{Op: "open", Path: path, Err: unix.EINVAL}
	}
	const dirFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	defer func() { _ = unix.Close(fd) }()
	dir := "/"
	uid := int64(os.Geteuid())
	if checkErr := checkInputDirectory(fd, dir, uid, rootOnly); checkErr != nil {
		return nil, checkErr
	}
	for part := range strings.SplitSeq(parent, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			return nil, &os.PathError{Op: "open", Path: path, Err: unix.EINVAL}
		}
		dir = filepath.Join(dir, part)
		next, openErr := unix.Openat(fd, part, dirFlags, 0)
		if openErr != nil {
			return nil, &os.PathError{Op: "open", Path: dir, Err: openErr}
		}
		_ = unix.Close(fd)
		fd = next
		if checkErr := checkInputDirectory(fd, dir, uid, rootOnly); checkErr != nil {
			return nil, checkErr
		}
	}
	// Each checked directory stays pinned until its child is opened. O_PATH
	// allows traversal through directories with search but not read access.
	file, err := unix.Openat(fd, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(file), path), nil
}

func checkInputDirectory(fd int, path string, uid int64, rootOnly bool) error {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if stat.Uid != 0 && (rootOnly || int64(stat.Uid) != uid) ||
		stat.Mode&0o022 != 0 && stat.Mode&unix.S_ISVTX == 0 {
		return fmt.Errorf("owned input requires trusted real directory ancestors: %s (%#o)", path, stat.Mode)
	}
	return nil
}
