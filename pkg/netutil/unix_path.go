package netutil

import (
	"errors"
	"path/filepath"
	"strings"
)

// MaxUnixSocketPathBytes is the pathname limit enforced by [ValidateUnixSocketPath],
// excluding the terminating NUL.
const MaxUnixSocketPathBytes = 107

// ValidateUnixSocketPath rejects paths that are not clean and absolute, are
// "/", contain a NUL, or exceed [MaxUnixSocketPathBytes]. It does not access
// the filesystem.
func ValidateUnixSocketPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" ||
		strings.ContainsRune(path, 0) || len(path) > MaxUnixSocketPathBytes {
		return errors.New("Unix socket requires a clean absolute path of at most 107 bytes")
	}
	return nil
}
