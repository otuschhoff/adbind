package kerberos

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v9/credentials"
)

const (
	fileCCacheSupported = true
	ccacheFileMode      = 0o600
)

func resolveFileCCacheDetailed(override string) (CCacheResolution, error) {
	return resolveFileCCacheWithDefaultProfile(override, "/etc/krb5.conf")
}

func validateKRB5ConfigEnv(override string) error {
	if override != "" || os.Getenv("KRB5CCNAME") != "" {
		return nil
	}
	envCfg := os.Getenv("KRB5_CONFIG")
	if envCfg == "" {
		return nil
	}
	for p := range strings.SplitSeq(envCfg, string(os.PathListSeparator)) {
		if p == "" || !filepath.IsAbs(p) {
			return ErrCCacheDestination
		}
	}
	return nil
}

func resolveFileCCacheWithDefaultProfile(override, defaultProfile string) (CCacheResolution, error) {
	if override != "" {
		normalized, reason := normalizeOverrideCCache(override, false)
		if reason != "" {
			return CCacheResolution{Source: CCacheSourceOverride, Reason: reason}, ErrCCacheDestination
		}
		override = normalized
	}
	if err := validateKRB5ConfigEnv(override); err != nil {
		return CCacheResolution{Source: CCacheSourceKRB5Config, Reason: "krb5_conf_invalid_path"}, err
	}
	res, err := credentials.ResolveDefaultCCache(
		credentials.WithCCacheOverride(override),
		credentials.WithDefaultConfigPath(defaultProfile),
	)
	if err != nil {
		return mapCCacheResolutionError(err), ErrCCacheDestination
	}
	source := mapCCacheSource(res.Source)
	if res.Scheme != "" && !strings.EqualFold(res.Scheme, "FILE") {
		return CCacheResolution{Source: source, Reason: ccacheReasonUnsupportedScheme + res.Scheme}, ErrCCacheDestination
	}
	path, pathErr := absoluteFileCache(res.Path)
	if pathErr != nil {
		return CCacheResolution{Source: source, Reason: ccacheReasonInvalidPath}, ErrCCacheDestination
	}
	return CCacheResolution{Source: source, Path: path}, nil
}

func mapCCacheSource(source credentials.CCacheSource) CCacheResolutionSource {
	switch source {
	case credentials.CCacheSourceOverride:
		return CCacheSourceOverride
	case credentials.CCacheSourceEnv:
		return CCacheSourceKRB5CCNAME
	case credentials.CCacheSourceConfig:
		return CCacheSourceKRB5Config
	case credentials.CCacheSourceDefault:
		return CCacheSourceDefault
	default:
		return CCacheSourceNone
	}
}

func mapCCacheResolutionError(err error) CCacheResolution {
	if schemeErr, ok := errors.AsType[*credentials.UnsupportedCCacheSchemeError](err); ok {
		return CCacheResolution{
			Source: mapCCacheSource(schemeErr.Source),
			Reason: ccacheReasonUnsupportedScheme + schemeErr.Scheme,
		}
	}
	if pathErr, ok := errors.AsType[*credentials.InvalidCCachePathError](err); ok {
		reason := ccacheReasonInvalidPath
		if pathErr.Reason == "path is not absolute" {
			reason = ccacheReasonRelativePath
		}
		return CCacheResolution{
			Source: mapCCacheSource(pathErr.Source),
			Reason: reason,
		}
	}
	if tokenErr, ok := errors.AsType[*credentials.UnexpandableCCacheTokenError](err); ok {
		reason := "token_expansion_failed"
		if tokenErr.Token == "%{username}" {
			reason = "unexpanded_username_token"
		}
		return CCacheResolution{
			Source: mapCCacheSource(tokenErr.Source),
			Reason: reason,
		}
	}
	if cfgErr, ok := errors.AsType[*credentials.ConfigResolutionError](err); ok {
		return CCacheResolution{
			Source: CCacheSourceKRB5Config,
			Reason: mapConfigResolutionReason(cfgErr),
		}
	}
	return CCacheResolution{Source: CCacheSourceNone, Reason: ccacheReasonInvalidPath}
}

func mapConfigResolutionReason(cfgErr *credentials.ConfigResolutionError) string {
	switch {
	case errors.Is(cfgErr, credentials.ErrUnsupportedConfigDirective):
		return "krb5_conf_unsupported_directive"
	case errors.Is(cfgErr, credentials.ErrConfigMalformed):
		return "krb5_conf_invalid"
	default:
		return "krb5_conf_unreadable"
	}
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
	fd, err := unix.Openat(dir, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, ccacheFileMode)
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
	if err := file.Chmod(ccacheFileMode); err != nil {
		return err //nolint:wrapcheck // The public boundary redacts OS diagnostics.
	}
	var stat unix.Stat_t
	uid := uint32(os.Geteuid()) // #nosec G115 -- Preserve the unsigned uid_t bit pattern.
	if unix.Fstat(int(file.Fd()), &stat) != nil || stat.Uid != uid || stat.Nlink != 1 ||
		stat.Mode != unix.S_IFREG|ccacheFileMode {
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
