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

	"github.com/otuschhoff/adbind/ad/observe"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/credentials"
)

const fileCCacheSupported = true

func resolveFileCCacheDetailed(override string) (CCacheResolution, error) {
	if override != "" {
		path, reason, err := classifyCCacheName(override)
		return CCacheResolution{Source: CCacheSourceOverride, Path: path, Reason: reason}, err
	}
	if name := os.Getenv("KRB5CCNAME"); name != "" {
		path, reason, err := classifyCCacheName(name)
		return CCacheResolution{Source: CCacheSourceKRB5CCNAME, Path: path, Reason: reason}, err
	}
	return resolveConfiguredFileCCache()
}

func resolveConfiguredFileCCache() (CCacheResolution, error) {
	profile := os.Getenv("KRB5_CONFIG")
	if profile == "" {
		profile = "/etc/krb5.conf"
	}
	if !filepath.IsAbs(profile) || strings.ContainsRune(profile, ':') {
		return CCacheResolution{Source: CCacheSourceKRB5Config, Reason: "krb5_conf_invalid_path"}, ErrCCacheDestination
	}
	name, reason, err := configuredFileCCache(profile)
	if err != nil {
		return CCacheResolution{Source: CCacheSourceKRB5Config, Reason: reason}, err
	}
	if strings.Contains(name, "%{username}") {
		// The backend replaces an unavailable username with an empty string.
		// Do not treat that as a successfully resolved profile.
		return CCacheResolution{Source: CCacheSourceKRB5Config, Reason: "unexpanded_username_token"}, ErrCCacheDestination
	}
	if scheme, unsupported := unsupportedCCacheScheme(name); unsupported {
		return CCacheResolution{Source: CCacheSourceKRB5Config, Reason: "unsupported_scheme:" + scheme}, ErrCCacheDestination
	}
	if strings.HasPrefix(name, "/") {
		name = "FILE:" + name
	}
	resolved, err := credentials.ResolveCCacheName(name)
	if err != nil {
		return CCacheResolution{Source: CCacheSourceKRB5Config, Reason: "token_expansion_failed"}, ErrCCacheDestination
	}
	path, reason, err := classifyCCacheName(resolved)
	return CCacheResolution{Source: CCacheSourceKRB5Config, Path: path, Reason: reason}, err
}

func classifyCCacheName(name string) (string, string, error) {
	if scheme, unsupported := unsupportedCCacheScheme(name); unsupported {
		return "", "unsupported_scheme:" + scheme, ErrCCacheDestination
	}
	trimmed := strings.TrimPrefix(name, "FILE:")
	if !filepath.IsAbs(trimmed) {
		return "", "relative_path", ErrCCacheDestination
	}
	path, err := absoluteFileCache(name)
	if err != nil {
		return "", "invalid_path", err
	}
	return path, "", nil
}

func unsupportedCCacheScheme(name string) (string, bool) {
	if strings.HasPrefix(name, "/") {
		return "", false
	}
	scheme, _, hasColon := strings.Cut(name, ":")
	if !hasColon || scheme == "FILE" {
		return "", false
	}
	if !isCCacheSchemeToken(scheme) {
		return "", false
	}
	return strings.ToUpper(scheme), true
}

func isCCacheSchemeToken(value string) bool {
	if value == "" || len(value) > 16 {
		return false
	}
	for i := range len(value) {
		ch := value[i]
		isLetter := (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
		isDigit := ch >= '0' && ch <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit && ch != '_' && ch != '-' {
			return false
		}
	}
	return true
}

func configuredFileCCache(profile string) (string, string, error) {
	const maxProfileBytes = 1 << 20
	f, err := os.OpenFile(profile, os.O_RDONLY|unix.O_NONBLOCK, 0) // #nosec G304 G703 -- Caller-selected absolute Kerberos profile, not a path under a fixed root.
	if err != nil {
		return "", "krb5_conf_unreadable", ErrCCacheDestination
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", "krb5_conf_unreadable", ErrCCacheDestination
	}
	data, err := io.ReadAll(io.LimitReader(f, maxProfileBytes+1))
	if err != nil || len(data) > maxProfileBytes {
		return "", "krb5_conf_unreadable", ErrCCacheDestination
	}
	// The backend seeds a built-in FILE name and ignores top-level includes.
	// Require an explicit setting in a standalone profile before accepting it.
	value, reason := explicitDefaultCCache(data)
	if reason != "" {
		return "", reason, ErrCCacheDestination
	}
	cfg, err := krbconfig.NewFromReader(bytes.NewReader(data))
	if err != nil || cfg.LibDefaults.DefaultCCacheName != value {
		return "", "krb5_conf_invalid", ErrCCacheDestination
	}
	return value, "", nil
}

func explicitDefaultCCache(data []byte) (string, string) {
	var value string
	inDefaults := false
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		setting, nextDefaults, reason := parseDefaultCCacheLine(scanner.Text(), inDefaults)
		inDefaults = nextDefaults
		if reason != "" {
			return "", reason
		}
		if setting != "" {
			if value != "" {
				return "", "krb5_conf_invalid"
			}
			value = setting
		}
	}
	if scanner.Err() != nil {
		return "", "krb5_conf_unreadable"
	}
	if value == "" {
		return "", "krb5_conf_unset"
	}
	return value, ""
}

func parseDefaultCCacheLine(raw string, inDefaults bool) (string, bool, string) {
	line, _, _ := strings.Cut(raw, "#")
	line, _, _ = strings.Cut(line, ";")
	line = strings.TrimSpace(line)
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", inDefaults, ""
	}
	switch fields[0] {
	case "include", "includedir", "module":
		return "", inDefaults, "krb5_conf_includes_unsupported"
	}
	if strings.HasPrefix(line, "[") {
		return "", line == "[libdefaults]", ""
	}
	key, setting, found := strings.Cut(line, "=")
	if !inDefaults || !found || !strings.EqualFold(strings.TrimSpace(key), "default_ccache_name") {
		return "", inDefaults, ""
	}
	setting = strings.TrimSpace(setting)
	if setting == "" || strings.ContainsRune(setting, '=') {
		return "", inDefaults, "krb5_conf_invalid"
	}
	return setting, inDefaults, ""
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
		next, stepErr := openCCacheComponent(fd, component, flags, uid)
		if stepErr != nil {
			return -1, stepErr
		}
		fd = next
	}
	return fd, nil
}

func openCCacheComponent(parent int, component string, flags int, uid uint32) (int, error) {
	next, openErr := unix.Openat(parent, component, flags, 0)
	_ = unix.Close(parent)
	if errors.Is(openErr, unix.ENOENT) {
		return -1, ErrCCachePublish
	}
	if errors.Is(openErr, unix.EACCES) || errors.Is(openErr, unix.EPERM) {
		return -1, observe.WithReason(ErrCCacheUnsafe, "permission_denied") //nolint:wrapcheck // Preserve ErrCCacheUnsafe with a redacted observation reason.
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
	return next, nil
}
