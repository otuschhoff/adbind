package kerberos

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/credentials"
)

const fileCCacheSupported = true

func resolveFileCCache(override string) (string, error) {
	if override != "" {
		return absoluteFileCache(override)
	}
	if name := os.Getenv("KRB5CCNAME"); name != "" {
		return absoluteFileCache(name)
	}
	profile := os.Getenv("KRB5_CONFIG")
	if profile == "" {
		profile = "/etc/krb5.conf"
	}
	if !filepath.IsAbs(profile) || strings.ContainsRune(profile, ':') {
		return "", ErrCCacheDestination
	}
	name, err := configuredFileCCache(profile)
	if err != nil {
		return "", err
	}
	if strings.Contains(name, "%{username}") {
		// The backend replaces an unavailable username with an empty string.
		// Do not treat that as a successfully resolved profile.
		return "", ErrCCacheDestination
	}
	if strings.HasPrefix(name, "/") {
		name = "FILE:" + name
	}
	path, err := credentials.ResolveCCacheName(name)
	if err != nil {
		return "", ErrCCacheDestination
	}
	return absoluteFileCache(path)
}

func configuredFileCCache(profile string) (string, error) {
	const maxProfileBytes = 1 << 20
	f, err := os.OpenFile(profile, os.O_RDONLY|unix.O_NONBLOCK, 0) // #nosec G304 G703 -- Caller-selected absolute Kerberos profile, not a path under a fixed root.
	if err != nil {
		return "", ErrCCacheDestination
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", ErrCCacheDestination
	}
	data, err := io.ReadAll(io.LimitReader(f, maxProfileBytes+1))
	if err != nil || len(data) > maxProfileBytes {
		return "", ErrCCacheDestination
	}
	// The backend seeds a built-in FILE name and ignores top-level includes.
	// Require an explicit setting in a standalone profile before accepting it.
	value, ok := explicitDefaultCCache(data)
	if !ok {
		return "", ErrCCacheDestination
	}
	cfg, err := krbconfig.NewFromReader(bytes.NewReader(data))
	if err != nil || cfg.LibDefaults.DefaultCCacheName != value {
		return "", ErrCCacheDestination
	}
	return value, nil
}

func explicitDefaultCCache(data []byte) (string, bool) {
	var value string
	inDefaults := false
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		line, _, _ = strings.Cut(line, ";")
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "include", "includedir", "module":
			return "", false
		}
		if strings.HasPrefix(line, "[") {
			inDefaults = line == "[libdefaults]"
		}
		key, setting, found := strings.Cut(line, "=")
		if inDefaults && found && strings.EqualFold(strings.TrimSpace(key), "default_ccache_name") {
			setting = strings.TrimSpace(setting)
			if value != "" || setting == "" || strings.ContainsRune(setting, '=') {
				return "", false
			}
			value = setting
		}
	}
	return value, scanner.Err() == nil && value != ""
}

func writeLeaseCCache(
	ctx context.Context, path string, request cacheWrite, commit func(func() error) error,
) (CCacheWriteResult, error) {
	if err := ctx.Err(); err != nil {
		return 0, err //nolint:wrapcheck // Preserve the exact context error.
	}
	dir, err := openCCacheParent(filepath.Dir(path))
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(dir) }()
	name := filepath.Base(path)
	if request.policy != CCacheCreateOnly {
		return updateFileCCache(ctx, dir, name, request, commit)
	}
	var existing unix.Stat_t
	switch statErr := unix.Fstatat(dir, name, &existing, unix.AT_SYMLINK_NOFOLLOW); {
	case statErr == nil:
		return 0, ErrCCacheExists
	case !errors.Is(statErr, unix.ENOENT):
		return 0, ErrCCachePublish
	}
	if err := publishFileCCache(dir, name, request.data, commit, nil); err != nil {
		return 0, err
	}
	return CCacheCreated, nil
}

func publishFileCCache(dir int, name string, data []byte, commit func(func() error) error, existing *unix.Stat_t) error {
	temp := ".ad-ccache-" + rand.Text()
	fd, err := unix.Openat(dir, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return ErrCCachePublish
	}
	published := false
	defer func() {
		if !published {
			_ = unix.Unlinkat(dir, temp, 0)
		}
	}()
	file := os.NewFile(uintptr(fd), temp)
	writeErr := writeFileCCache(file, data)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return ErrCCachePublish
	}
	return commit(func() error {
		if existing != nil {
			if err := verifyCCacheDestination(dir, name, *existing); err != nil {
				return err
			}
		}
		var flags uint = unix.RENAME_NOREPLACE
		if existing != nil {
			flags = 0
		}
		switch err := unix.Renameat2(dir, temp, dir, name, flags); {
		case err == nil:
			published = true
			return nil
		case errors.Is(err, unix.EEXIST):
			return ErrCCacheExists
		default:
			return ErrCCachePublish
		}
	})
}

func writeFileCCache(file *os.File, data []byte) error {
	if err := file.Chmod(0o600); err != nil {
		return err //nolint:wrapcheck // The public boundary redacts OS diagnostics.
	}
	var stat unix.Stat_t
	uid := uint32(os.Geteuid()) // #nosec G115 -- Preserve the unsigned uid_t bit pattern.
	if unix.Fstat(int(file.Fd()), &stat) != nil || stat.Uid != uid || stat.Nlink != 1 ||
		stat.Mode != unix.S_IFREG|0o600 {
		return ErrCCachePublish
	}
	if _, err := file.Write(data); err != nil {
		return err //nolint:wrapcheck // The public boundary redacts OS diagnostics.
	}
	return file.Sync() //nolint:wrapcheck // The public boundary redacts OS diagnostics.
}

func openCCacheParent(path string) (int, error) {
	flags := unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return -1, ErrCCacheUnsafe
	}
	uid := uint32(os.Geteuid()) // #nosec G115 -- Preserve the unsigned uid_t bit pattern.
	for component := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		if component == "" {
			continue
		}
		next, openErr := unix.Openat(fd, component, flags, 0)
		_ = unix.Close(fd)
		if errors.Is(openErr, unix.ENOENT) {
			return -1, ErrCCachePublish
		}
		if openErr != nil {
			return -1, ErrCCacheUnsafe
		}
		var stat unix.Stat_t
		if unix.Fstat(next, &stat) != nil || (stat.Uid != 0 && stat.Uid != uid) ||
			(stat.Mode&0o022 != 0 && stat.Mode&unix.S_ISVTX == 0) {
			_ = unix.Close(next)
			return -1, ErrCCacheUnsafe
		}
		fd = next
	}
	return fd, nil
}
