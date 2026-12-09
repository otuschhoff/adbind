//go:build linux

package automount

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// O_PATH inspects an untriggered automount without activating it. Each directory
// is checked before walking another component, and credential contents are
// never opened. Publication must revalidate this metadata against later changes.
func verifyCredentials(ctx context.Context, path string) (err error) {
	if !canonicalAbsolute(path) || !strings.HasPrefix(path, "/etc/adbind/mount-credentials/") {
		return ErrCredentials
	}
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open root for credential verification: %w", err)
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()
	parts := strings.SplitSeq(path[1:], "/")
	for part := range parts {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("inspect credential path components: %w", err)
		}
		if err := inspectCredentialParent(fd); err != nil {
			return err
		}
		next, err := unix.Openat(fd, part, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open credential path component: %w", err)
		}
		closeErr := unix.Close(fd)
		fd = next
		if closeErr != nil {
			return fmt.Errorf("close credential parent directory: %w", closeErr)
		}
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return fmt.Errorf("inspect credential file metadata: %w", err)
	}
	return credentialFile(stat)
}

func inspectCredentialParent(fd int) error {
	var parent unix.Stat_t
	if err := unix.Fstat(fd, &parent); err != nil {
		return fmt.Errorf("inspect credential parent directory: %w", err)
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return fmt.Errorf("identify credential parent filesystem: %w", err)
	}
	return credentialDirectory(parent, fs)
}

func credentialDirectory(stat unix.Stat_t, fs unix.Statfs_t) error {
	if stat.Uid != 0 || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&0o022 != 0 || fs.Type == unix.AUTOFS_SUPER_MAGIC {
		return errors.New("credential ancestry must be root-controlled real directories without automounts")
	}
	return nil
}

func credentialFile(stat unix.Stat_t) error {
	if stat.Uid != 0 || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&modePermMask != modeFileSecret || stat.Nlink != 1 {
		return errors.New("credential must be a root-owned 0600 non-linked regular file")
	}
	return nil
}
