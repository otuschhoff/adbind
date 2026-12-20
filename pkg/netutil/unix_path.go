package netutil

import (
	"fmt"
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
		return fmt.Errorf("unix socket requires a clean absolute path of at most %d bytes", MaxUnixSocketPathBytes)
	}
	return nil
}
