//go:build !windows

package ldapclient

import (
	"os"
	"testing"
)

func assertPrivateCaptureFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("unsafe capture permissions: %v, %v", info, err)
	}
}
