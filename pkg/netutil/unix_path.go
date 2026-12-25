package netutil

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
)

// MaxUnixSocketPathBytes is the pathname limit enforced by [ValidateUnixSocketPath],
// excluding the terminating NUL.
const MaxUnixSocketPathBytes = 107

// ValidateUnixSocketPath rejects paths that are not clean and absolute, are
// "/", contain control characters (including NUL/CR/LF), or exceed
// [MaxUnixSocketPathBytes]. It does not access the filesystem.
func ValidateUnixSocketPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" ||
		strings.ContainsFunc(path, unicode.IsControl) || len(path) > MaxUnixSocketPathBytes {
		return fmt.Errorf("unix socket requires a clean absolute path of at most %d bytes", MaxUnixSocketPathBytes)
	}
	return nil
}
