//go:build !windows

package windowsplatform

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestNonWindowsPlatformOperationsFailExplicitly(t *testing.T) {
	if paths, err := DefaultPaths(); paths != (Paths{}) || !errors.Is(err, ErrUnsupported) {
		t.Fatal("non-Windows known folders fabricated", err)
	}
	if state, err := OpenState(filepath.Join(t.TempDir(), "state")); state != nil || !errors.Is(err, ErrUnsupported) {
		t.Fatal("non-Windows private state fabricated", err)
	}
	if err := PreparePrivateDirectory(filepath.Join(t.TempDir(), "state")); !errors.Is(err, ErrUnsupported) {
		t.Fatal("non-Windows Windows ACL operation accepted", err)
	}
}
