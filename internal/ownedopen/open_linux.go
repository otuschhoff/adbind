// Package ownedopen opens Linux files below descriptor-verified trusted ancestors.
package ownedopen

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Open pins each trusted ancestor and never follows a symlink. With
// privateParent, even a sticky directory cannot be the immediate parent
// if it grants group or other write access.
func Open(path string, flags int, mode uint32, rootOnly, privateParent bool) (*os.File, error) {
	parent, leaf, err := splitPath(path, flags)
	if err != nil {
		return nil, err
	}
	const dirFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	defer func() { _ = unix.Close(fd) }()
	dir := "/"
	uid := int64(os.Geteuid())
	if checkErr := checkInputDirectory(fd, dir, uid, rootOnly, false); checkErr != nil {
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
		if checkErr := checkInputDirectory(fd, dir, uid, rootOnly, false); checkErr != nil {
			return nil, checkErr
		}
	}
	if privateParent {
		if checkErr := checkInputDirectory(fd, dir, uid, rootOnly, true); checkErr != nil {
			return nil, checkErr
		}
	}
	// Each checked directory stays pinned until its child is opened. O_PATH
	// allows traversal through directories with search but not read access.
	file, err := unix.Openat(fd, leaf, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, mode)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(file), path), nil
}

func splitPath(path string, flags int) (string, string, error) {
	if !filepath.IsAbs(path) {
		return "", "", errors.New("owned input path must be absolute")
	}
	parent, leaf := filepath.Split(path)
	if leaf == "" || leaf == ".." || leaf == "." && flags&unix.O_DIRECTORY == 0 {
		return "", "", &os.PathError{Op: "open", Path: path, Err: unix.EINVAL}
	}
	return parent, leaf, nil
}

const groupOtherWriteMask = 0o022

func checkInputDirectory(fd int, path string, uid int64, rootOnly, private bool) error {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if stat.Uid != 0 && (rootOnly || int64(stat.Uid) != uid) ||
		stat.Mode&groupOtherWriteMask != 0 && (private || stat.Mode&unix.S_ISVTX == 0) {
		return fmt.Errorf("owned input requires trusted real directory ancestors: %s (%#o)", path, stat.Mode)
	}
	return nil
}
