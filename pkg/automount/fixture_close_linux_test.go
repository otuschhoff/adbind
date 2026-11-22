//go:build linux

package automount

import (
	"io"
	"testing"
)

func closeAutomountFixture(t *testing.T, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil {
		t.Errorf("close automount fixture: %v", err)
	}
}
