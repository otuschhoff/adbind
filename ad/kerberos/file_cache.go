package kerberos

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

var (
	// ErrCCacheDestination indicates an invalid or unresolved FILE cache name.
	ErrCCacheDestination = errors.New("kerberos FILE cache destination cannot be resolved")
	// ErrCCacheUnsupported indicates an unsupported platform, source, or snapshot.
	ErrCCacheUnsupported = errors.New("kerberos FILE cache operation unsupported")
	// ErrCCacheExists indicates that the SDK refused to replace an existing entry.
	ErrCCacheExists = errors.New("kerberos FILE cache destination already exists; update unsupported")
	// ErrCCacheUnsafe indicates an unsafe cache file or parent path.
	ErrCCacheUnsafe = errors.New("kerberos FILE cache destination is unsafe")
	// ErrCCachePublish indicates that no cache change could be published.
	ErrCCachePublish = errors.New("kerberos FILE cache publication failed")
	// ErrCCachePrincipalMismatch indicates that the cache has a different primary principal.
	ErrCCachePrincipalMismatch = errors.New("kerberos FILE cache primary principal mismatch")
	// ErrCCacheInvalid indicates malformed or unsupported existing cache contents.
	ErrCCacheInvalid = errors.New("kerberos FILE cache contents are malformed or unsupported")
	// ErrCCacheConflict indicates a busy SDK writer lock or a changed destination.
	ErrCCacheConflict = errors.New("kerberos FILE cache update conflict")
	// ErrCCachePolicy indicates an unknown write policy.
	ErrCCachePolicy = errors.New("unknown kerberos FILE cache write policy")
)

// CCacheWritePolicy determines whether an existing FILE cache may be changed.
type CCacheWritePolicy uint8

const (
	// CCacheCreateOnly is the zero-value policy and never replaces an existing path.
	CCacheCreateOnly CCacheWritePolicy = iota
	// CCacheCreateOrMerge creates or merges the lease's TGT into a same-principal cache.
	CCacheCreateOrMerge
	// CCacheReplace requires an existing same-principal cache and discards all
	// its entries in favor of the original password-acquired TGT.
	CCacheReplace
)

// CCacheWriteResult reports the outcome of a successful FILE cache write.
// The zero value indicates no successful operation.
type CCacheWriteResult uint8

const (
	// CCacheCreated indicates a new cache was published.
	CCacheCreated CCacheWriteResult = iota + 1
	// CCacheUpdated indicates an existing cache was updated.
	CCacheUpdated
	// CCacheUnchanged indicates merge retained the existing cache byte-for-byte.
	CCacheUnchanged
)

// CCacheResolutionSource identifies which configuration source was inspected
// when resolving a Linux FILE credential cache path.
// CCacheSourceDefault indicates the MIT Kerberos Linux fallback
// (/tmp/krb5cc_<euid>) used when override and KRB5CCNAME are unset and
// krb5.conf either omits default_ccache_name or the default /etc/krb5.conf
// does not exist.
type CCacheResolutionSource string

// Configuration sources inspected by ResolveFileCCacheDetailed.
const (
	CCacheSourceNone       CCacheResolutionSource = "none"
	CCacheSourceOverride   CCacheResolutionSource = "override"
	CCacheSourceKRB5CCNAME CCacheResolutionSource = "KRB5CCNAME"
	CCacheSourceKRB5Config CCacheResolutionSource = "KRB5_CONFIG"
	CCacheSourceDefault    CCacheResolutionSource = "default"
)

// CCacheResolution reports the inspected source, resolved FILE path (when
// valid), and a redacted failure reason (when rejected) without exposing raw
// environment values, usernames, or profile contents.
type CCacheResolution struct {
	Source CCacheResolutionSource
	Path   string
	Reason string
}

func absoluteFileCache(name string) (string, error) {
	path, err := cachePath(name)
	if err != nil || strings.ContainsRune(path, 0) || path == "/" || path != filepath.Clean(path) {
		return "", ErrCCacheDestination
	}
	return path, nil
}

// ResolveFileCCache returns an absolute FILE cache path without opening or
// creating the cache. On Linux it selects a nonempty override, then nonempty
// KRB5CCNAME, then a configured default_ccache_name in krb5.conf, and finally
// falls back to /tmp/krb5cc_<euid>. On darwin it resolves override, KRB5CCNAME,
// or /tmp/krb5cc_<euid>. On windows it resolves an explicit override or
// KRB5CCNAME FILE: path (without misclassifying drive letters such as C:\...).
// Explicit relative override paths (for example "./cache" or "FILE:./cache")
// are normalized via filepath.Abs across all platforms; KRB5CCNAME and
// krb5.conf paths remain fail-closed and must already be absolute.
// Explicit invalid/unsupported sources fail closed without falling back.
// Use the result as Options.CCache or with SaveTGT (Linux only).
func ResolveFileCCache(override string) (string, error) {
	res, err := resolveFileCCacheDetailed(override)
	return res.Path, err
}

// ResolveFileCCacheDetailed resolves an absolute FILE cache path without
// opening or creating the cache, reporting which source was inspected
// (including CCacheSourceDefault for the /tmp/krb5cc_<euid> fallback on Linux
// and darwin) and a redacted failure reason when resolution fails.
func ResolveFileCCacheDetailed(override string) (CCacheResolution, error) {
	return resolveFileCCacheDetailed(override)
}

const (
	ccacheReasonInvalidPath         = "invalid_path"
	ccacheReasonRelativePath        = "relative_path"
	ccacheReasonUnsupportedScheme   = "unsupported_scheme:"
	ccacheReasonNotConfigured       = "not_configured"
	ccacheReasonUnsupportedPlatform = "unsupported_platform"
	minCCacheSchemeLen              = 2
)

// normalizeOverrideCCache normalizes a relative explicit override path
// ("./cache" or "FILE:./cache") to an absolute FILE: path via filepath.Abs
// while preserving unsupported schemes (KCM:, DIR:, etc.) and empty/invalid
// paths so callers still fail closed on them.
func normalizeOverrideCCache(override string, windowsPaths bool) (string, string) {
	if override == "" || strings.ContainsRune(override, 0) {
		return override, ""
	}
	path, reason := stripCCacheScheme(override, windowsPaths)
	if reason != "" {
		return "", reason
	}
	if path == "" {
		return "", ccacheReasonInvalidPath
	}
	if isAbsoluteCCachePath(path, windowsPaths) {
		return override, ""
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", ccacheReasonInvalidPath
	}
	if windowsPaths {
		abs = strings.ReplaceAll(abs, "/", `\`)
	}
	return "FILE:" + abs, ""
}

func isAbsoluteCCachePath(path string, windowsPaths bool) bool {
	if windowsPaths {
		const minWinAbsLen = 3
		return len(path) >= minWinAbsLen && isASCIIAlpha(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/')
	}
	return strings.HasPrefix(path, "/")
}

func resolvePortableFileCCache(override, envVal, goos string, euid int) (CCacheResolution, error) {
	if goos != "darwin" && goos != "windows" {
		return CCacheResolution{Source: CCacheSourceNone, Reason: ccacheReasonUnsupportedPlatform}, ErrCCacheUnsupported
	}
	windowsPaths := goos == "windows"
	if override != "" {
		normalized, reason := normalizeOverrideCCache(override, windowsPaths)
		if reason != "" {
			return CCacheResolution{Source: CCacheSourceOverride, Reason: reason}, ErrCCacheDestination
		}
		return parsePortableCCacheValue(normalized, CCacheSourceOverride, windowsPaths)
	}
	if envVal != "" {
		return parsePortableCCacheValue(envVal, CCacheSourceKRB5CCNAME, windowsPaths)
	}
	if goos == "darwin" {
		return CCacheResolution{
			Source: CCacheSourceDefault,
			Path:   fmt.Sprintf("/tmp/krb5cc_%d", euid),
		}, nil
	}
	return CCacheResolution{Source: CCacheSourceNone, Reason: ccacheReasonNotConfigured}, ErrCCacheDestination
}

func parsePortableCCacheValue(raw string, source CCacheResolutionSource, windowsPaths bool) (CCacheResolution, error) {
	if strings.ContainsRune(raw, 0) {
		return CCacheResolution{Source: source, Reason: ccacheReasonInvalidPath}, ErrCCacheDestination
	}
	path, reason := stripCCacheScheme(raw, windowsPaths)
	if reason != "" {
		return CCacheResolution{Source: source, Reason: reason}, ErrCCacheDestination
	}
	cleaned, reason := cleanAbsoluteCCachePath(path, windowsPaths)
	if reason != "" {
		return CCacheResolution{Source: source, Reason: reason}, ErrCCacheDestination
	}
	return CCacheResolution{Source: source, Path: cleaned}, nil
}

func stripCCacheScheme(raw string, windowsPaths bool) (string, string) {
	idx := strings.IndexByte(raw, ':')
	if idx < 0 {
		return raw, ""
	}
	if idx == 0 {
		return "", ccacheReasonInvalidPath
	}
	// On Windows, a single ASCII drive letter followed by ':' is a volume
	// prefix (e.g. C:\Users\...), not a Kerberos cache scheme.
	if windowsPaths && idx == 1 && isASCIIAlpha(raw[0]) {
		return raw, ""
	}
	scheme := raw[:idx]
	if isCCacheSchemeName(scheme) {
		if strings.EqualFold(scheme, "FILE") {
			return raw[idx+1:], ""
		}
		return "", ccacheReasonUnsupportedScheme + strings.ToUpper(scheme)
	}
	return raw, ""
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func isCCacheSchemeName(s string) bool {
	if len(s) < minCCacheSchemeLen {
		return false
	}
	for i := range len(s) {
		ch := s[i]
		if !isASCIIAlpha(ch) && (ch < '0' || ch > '9') && ch != '_' && ch != '-' {
			return false
		}
	}
	return true
}

func cleanAbsoluteCCachePath(path string, windowsPaths bool) (string, string) {
	if path == "" || strings.ContainsRune(path, 0) {
		return "", ccacheReasonInvalidPath
	}
	if windowsPaths {
		return cleanWindowsAbsolutePath(path)
	}
	if !strings.HasPrefix(path, "/") {
		return "", ccacheReasonRelativePath
	}
	cleaned := filepath.Clean(path)
	if cleaned == "/" || cleaned != path {
		return "", ccacheReasonInvalidPath
	}
	return cleaned, ""
}

func cleanWindowsAbsolutePath(path string) (string, string) {
	const minWinAbsLen = 3
	if len(path) < minWinAbsLen || !isASCIIAlpha(path[0]) || path[1] != ':' || (path[2] != '\\' && path[2] != '/') {
		return "", ccacheReasonRelativePath
	}
	normalized := strings.ReplaceAll(path, "/", `\`)
	// Reject root-only paths ("C:\"), trailing slashes, empty segments ("\\"),
	// and uncleaned "." or ".." traversal segments.
	rest := normalized[minWinAbsLen:]
	if rest == "" {
		return "", ccacheReasonInvalidPath
	}
	for part := range strings.SplitSeq(rest, `\`) {
		if part == "" || part == "." || part == ".." {
			return "", ccacheReasonInvalidPath
		}
	}
	return normalized, ""
}

// SaveTGT explicitly creates a Linux FILE cache from the original password TGT.
// It never acquires or renews credentials and never replaces an existing path.
// The caller decides whether a successful protected bind warrants saving.
func (lease *Lease) SaveTGT(ctx context.Context, destination string) error {
	_, err := lease.SaveTGTWithPolicy(ctx, destination, CCacheCreateOnly)
	return err
}

// SaveTGTWithPolicy persists the original password-acquired TGT without network I/O.
// For merge or replacement, callers must exclude non-cooperating writers for
// the duration of the operation, including writers that may already have the
// old inode open. SDK updates use a nonblocking Linux directory flock and an
// inode read lock. Directory contention and detected replacement return
// ErrCCacheConflict; record-lock waits respect ctx.
// Pass a resolved absolute FILE destination on a local filesystem. On error
// the result is zero and this operation has not published a change.
func (lease *Lease) SaveTGTWithPolicy(
	ctx context.Context, destination string, policy CCacheWritePolicy,
) (CCacheWriteResult, error) {
	return lease.saveTGT(ctx, destination, policy, false)
}

// ErrCCacheIntegrity reports that a failed in-place write could not be rolled back.
var ErrCCacheIntegrity = errors.New("kerberos ccache integrity could not be restored")

// SaveTGTInPlace uses the same policy rules as SaveTGTWithPolicy but rewrites
// an existing inode under a FILE record lock. Cooperating readers are serialized,
// but crashes, unlocked readers, and external path replacement are not covered.
// ErrCCacheIntegrity indicates rollback failed and the cache may be damaged.
func (lease *Lease) SaveTGTInPlace(
	ctx context.Context, destination string, policy CCacheWritePolicy,
) (CCacheWriteResult, error) {
	return lease.saveTGT(ctx, destination, policy, true)
}

func (lease *Lease) saveTGT(
	ctx context.Context, destination string, policy CCacheWritePolicy, inPlace bool,
) (CCacheWriteResult, error) {
	if policy > CCacheReplace {
		return 0, ErrCCachePolicy
	}
	if lease == nil || lease.released.Load() {
		return 0, ErrClosed
	}
	if !fileCCacheSupported || !lease.password || lease.value == nil {
		return 0, ErrCCacheUnsupported
	}
	path, err := absoluteFileCache(destination)
	if err != nil {
		return 0, err
	}
	work, finish, err := lease.owner.begin(ctx)
	if err != nil {
		return 0, err
	}
	defer finish()
	held, err := lease.value.Retain()
	if err != nil {
		return 0, ErrClosed
	}
	defer held.Release()
	data, expires, err := held.MarshalInitialTGT()
	if errors.Is(err, ErrExpired) {
		return 0, ErrExpired
	}
	if err != nil {
		return 0, ErrCCacheUnsupported
	}
	defer clear(data)
	return writeLeaseCCache(work, path, cacheWrite{data: data, policy: policy, inPlace: inPlace}, func(publish func() error) error {
		return lease.publishTGT(work, path, expires, publish)
	})
}

func (lease *Lease) publishTGT(ctx context.Context, path string, expires time.Time, publish func() error) error {
	lease.publishMu.Lock()
	defer lease.publishMu.Unlock()
	lease.owner.mu.Lock()
	defer lease.owner.mu.Unlock()
	switch {
	case lease.released.Load() || lease.owner.closed:
		return ErrClosed
	case lease.owner.generation != lease.generation:
		return ErrCredentialsChanged
	case !time.Now().Before(expires):
		return ErrExpired
	}
	if err := ctx.Err(); err != nil {
		return err //nolint:wrapcheck // Preserve the exact context error.
	}
	if err := publish(); err != nil {
		return err
	}
	lease.ccachePath = path
	return nil
}

type cacheWrite struct {
	data    []byte
	policy  CCacheWritePolicy
	inPlace bool
}
