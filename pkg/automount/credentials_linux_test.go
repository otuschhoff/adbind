//go:build linux

package automount

import (
	"context"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCredentialMetadataRequiresRootPrivateRegularFileAndSafeAncestry(t *testing.T) {
	file := unix.Stat_t{Uid: 0, Mode: unix.S_IFREG | 0o600, Nlink: 1}
	if err := credentialFile(file); err != nil {
		t.Fatal("valid private metadata rejected", err)
	}
	for _, mutate := range []func(*unix.Stat_t){
		func(s *unix.Stat_t) { s.Uid = 1000 }, func(s *unix.Stat_t) { s.Mode = unix.S_IFREG | 0o640 }, func(s *unix.Stat_t) { s.Mode = unix.S_IFREG | 0o400 },
		func(s *unix.Stat_t) { s.Mode = unix.S_IFREG | 0o4600 }, func(s *unix.Stat_t) { s.Mode = unix.S_IFLNK | 0o600 },
		func(s *unix.Stat_t) { s.Mode = unix.S_IFDIR | 0o600 }, func(s *unix.Stat_t) { s.Mode = unix.S_IFIFO | 0o600 }, func(s *unix.Stat_t) { s.Nlink = 2 },
	} {
		next := file
		mutate(&next)
		if err := credentialFile(next); err == nil {
			t.Fatal("unsafe credential metadata accepted", next)
		}
	}
	dir := unix.Stat_t{Uid: 0, Mode: unix.S_IFDIR | 0o755}
	fs := unix.Statfs_t{}
	if err := credentialDirectory(dir, fs); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*unix.Stat_t, *unix.Statfs_t){
		func(s *unix.Stat_t, _ *unix.Statfs_t) { s.Uid = 1000 },
		func(s *unix.Stat_t, _ *unix.Statfs_t) { s.Mode = unix.S_IFDIR | 0o775 },
		func(s *unix.Stat_t, _ *unix.Statfs_t) { s.Mode = unix.S_IFDIR | 0o1777 },
		func(s *unix.Stat_t, _ *unix.Statfs_t) { s.Mode = unix.S_IFLNK | 0o755 },
		func(_ *unix.Stat_t, f *unix.Statfs_t) { f.Type = unix.AUTOFS_SUPER_MAGIC },
	} {
		next, volume := dir, fs
		mutate(&next, &volume)
		if err := credentialDirectory(next, volume); err == nil {
			t.Fatal("unsafe or automounted credential ancestry accepted")
		}
	}
	for _, path := range []string{"/tmp/secret", "/etc/adbind/mount-credentials", "/etc/adbind/mount-credentials/../secret", "/etc/adbind/mount-credentials//secret", "relative"} {
		if err := verifyCredentials(t.Context(), path); !errors.Is(err, ErrCredentials) {
			t.Fatal("unsafe path reached filesystem metadata walker", path, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := verifyCredentials(ctx, "/etc/adbind/mount-credentials/synthetic"); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled metadata walk continued", err)
	}
}
