package windowsinstall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestW14RemovalWaitsForTransientFileLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locked.exe")
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ,
		nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() {
		time.Sleep(150 * time.Millisecond)
		closed <- windows.CloseHandle(handle)
	}()
	err = removeManagedFile(t.Context(), path)
	closeErr := <-closed
	if err != nil || closeErr != nil {
		t.Fatal(errors.Join(err, closeErr))
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("locked file survived removal", err)
	}
}

func TestW14RemovalHonorsRollbackDeadline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locked.exe")
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ,
		nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer checkFixtureClose(t, "close cleanup fixture handle", func() error {
		return windows.CloseHandle(handle)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = removeCreatedDirectory(ctx, filepath.Dir(path))
	if !errors.Is(err, context.DeadlineExceeded) ||
		!errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatal("cleanup did not preserve lock and deadline errors", err)
	}

	if time.Since(start) > time.Second {
		t.Fatal("cleanup exceeded the shared rollback deadline")
	}
}

func checkFixtureClose(t *testing.T, operation string, cleanup func() error) {
	t.Helper()
	if err := cleanup(); err != nil {
		t.Errorf("%s: %v", operation, err)
	}
}
