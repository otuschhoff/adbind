package kerberos

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/otuschhoff/adbind/ad/adtls"
)

// ResolveFileCCacheFlag resolves an explicit CLI --ccache flag value (which
// may be a relative path such as "rel.ccache" or "FILE:rel.ccache") by
// normalizing relative FILE paths via [filepath.Abs] before delegating to
// [ResolveFileCCache]. Unsupported schemes (DIR:, KCM:, etc.), NUL bytes, and
// Windows drive letters are preserved fail-closed; when flag is empty, it
// delegates directly to [ResolveFileCCache]("") so KRB5CCNAME/krb5.conf remain
// strictly fail-closed on relative paths.
func ResolveFileCCacheFlag(flag string) (string, error) {
	if flag == "" {
		return ResolveFileCCache("")
	}
	if strings.ContainsRune(flag, 0) {
		return "", ErrCCacheDestination
	}
	windowsPaths := runtime.GOOS == "windows"
	path, reason := stripCCacheScheme(flag, windowsPaths)
	if reason != "" || path == "" {
		return "", ErrCCacheDestination
	}
	if !isAbsoluteCCachePath(path, windowsPaths) {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrCCacheDestination, err)
		}
		path = abs
	}
	return ResolveFileCCache("FILE:" + path)
}

// ConfigurePKINIT validates and populates PKINIT file paths and optional KDC
// CA trust on opts. Both certFile and keyFile are required and normalized via
// [filepath.Abs]. When caFile is non-empty, its CA bundle is loaded via
// [adtls.LoadCABundle] and compiled with [adtls.RootsAppend] into
// opts.PKINITTrust. On any error, opts is left unmodified.
func ConfigurePKINIT(opts *Options, certFile, keyFile, caFile string) error {
	if opts == nil {
		return errors.New("PKINIT options must not be nil")
	}
	certFile = strings.TrimSpace(certFile)
	keyFile = strings.TrimSpace(keyFile)
	caFile = strings.TrimSpace(caFile)
	if certFile == "" || keyFile == "" {
		return errors.New("PKINIT requires both certificate and private key paths")
	}
	if strings.ContainsRune(certFile, 0) || strings.ContainsRune(keyFile, 0) || strings.ContainsRune(caFile, 0) {
		return errors.New("PKINIT file paths must not contain NUL bytes")
	}
	absCert, err := filepath.Abs(certFile)
	if err != nil {
		return fmt.Errorf("resolve PKINIT certificate path: %w", err)
	}
	absKey, err := filepath.Abs(keyFile)
	if err != nil {
		return fmt.Errorf("resolve PKINIT private key path: %w", err)
	}
	var trust *adtls.PreparedTrust
	if caFile != "" {
		certs, loadErr := adtls.LoadCABundle(caFile)
		if loadErr != nil {
			return fmt.Errorf("load PKINIT CA bundle: %w", loadErr)
		}
		trust, err = adtls.PrepareTrust(adtls.ServerTrust{
			Mode:         adtls.RootsAppend,
			Certificates: certs,
		})
		if err != nil {
			return fmt.Errorf("prepare PKINIT CA trust: %w", err)
		}
	}
	opts.ClientCertificate = nil
	opts.ClientCertFile = absCert
	opts.ClientKeyFile = absKey
	if caFile != "" {
		opts.PKINITTrust = trust
	}
	return nil
}

// SourcePath returns the configured credential file path associated with
// source (Keytab, CCache, or ClientCertFile for PKINIT), or "" for sources
// without a file path.
func (o Options) SourcePath(source Source) string {
	switch source {
	case SourceKeytab:
		return o.Keytab
	case SourceCCache:
		return o.CCache
	case SourcePKINIT:
		return o.ClientCertFile
	case SourceAuto, SourceSSPI, SourcePassword:
		return ""
	default:
		return ""
	}
}

// ValidateRealm trims spaces around raw, rejects empty strings or forbidden
// realm characters (control characters, whitespace, '/', '@'), and returns
// the canonical uppercase Kerberos realm.
func ValidateRealm(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00/@") {
		return "", errors.New("invalid Kerberos realm")
	}
	realm := strings.TrimSpace(raw)
	if realm == "" || strings.ContainsAny(realm, " \t") {
		return "", errors.New("invalid Kerberos realm")
	}
	return strings.ToUpper(realm), nil
}

// ValidateSPN trims spaces around raw and rejects empty strings or forbidden
// control characters in a Kerberos service principal name (e.g. "smtp/mail.example.com").
func ValidateSPN(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", errors.New("invalid Kerberos service principal")
	}
	spn := strings.TrimSpace(raw)
	if spn == "" {
		return "", errors.New("invalid Kerberos service principal")
	}
	return spn, nil
}
