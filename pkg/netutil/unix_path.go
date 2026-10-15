package netutil

import (
	"errors"
	"path/filepath"
	"strings"
)

const MaxUnixSocketPathBytes = 107

func ValidateUnixSocketPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" ||
		strings.ContainsRune(path, 0) || len(path) > MaxUnixSocketPathBytes {
		return errors.New("Unix socket requires a clean absolute path of at most 107 bytes")
	}
	return nil
}
