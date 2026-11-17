//go:build !windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func openSyslogTestPrivate(path string) (*os.File, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	file, openErr := root.OpenFile(filepath.Base(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	closeErr := root.Close()
	if ioErr := errors.Join(openErr, closeErr); ioErr != nil {
		if file != nil {
			ioErr = errors.Join(ioErr, file.Close())
		}
		return nil, ioErr
	}
	return file, nil
}

func TestOpenSyslogTestPrivateOwnership(t *testing.T) {
	t.Parallel()
	const marker = "synthetic-private-fixture"
	path := filepath.Join(t.TempDir(), "private", "client.key")
	file, err := openSyslogTestPrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.WriteString(marker)
	if ioErr := errors.Join(writeErr, file.Close()); ioErr != nil {
		t.Fatalf("returned private-file ownership was unusable: %v", ioErr)
	}
	duplicate, duplicateErr := openSyslogTestPrivate(path)
	if duplicate != nil {
		if closeErr := duplicate.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal("duplicate creation returned an owner")
	}
	if !errors.Is(duplicateErr, os.ErrExist) {
		t.Fatalf("duplicate creation lost its existing-file cause: %v", duplicateErr)
	}
	body, err := netutil.ReadPrivateFile(path, 64)
	if err != nil || string(body) != marker {
		t.Fatalf("private permissions or exclusive content preservation failed: %v", err)
	}
}

func TestOpenSyslogTestPrivateRejectsUnownedTargets(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"parent-file", "symlink"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const marker = "unowned-target-fixture"
			dir := t.TempDir()
			target := filepath.Join(dir, "target")
			if err := os.WriteFile(target, []byte(marker), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(target, "client.key")
			if name == "symlink" {
				path = filepath.Join(dir, "client.key")
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}
			file, err := openSyslogTestPrivate(path)
			if file != nil {
				if closeErr := file.Close(); closeErr != nil {
					t.Error(closeErr)
				}
				t.Fatal("invalid destination returned a file owner")
			}
			pathError, hasPathError := errors.AsType[*os.PathError](err)
			if !hasPathError || pathError == nil || pathError.Op == "" {
				t.Fatalf("invalid destination lost its filesystem provenance: %v", err)
			}
			body, readErr := netutil.ReadPrivateFile(target, 64)
			if readErr != nil || string(body) != marker {
				t.Fatalf("failed creation modified its unowned target: %v", readErr)
			}
		})
	}
}
