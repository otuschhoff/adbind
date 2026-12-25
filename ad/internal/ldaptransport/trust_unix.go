//go:build !windows

package ldaptransport

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/otuschhoff/adbind/ad/internal/fileguard"
)

const (
	maxHostCAFileBytes     = 16 << 20
	maxHostCASnapshotBytes = 64 << 20
	maxHostCAFiles         = 10000
	ocspDirectChainLen     = 2
)

func systemRoots(diagnostic Diagnostic) (systemTrust, error) {
	pool := x509.NewCertPool()
	hash := sha256.New()
	total, files := 0, 0
	add := func(path string, required bool) error {
		body, err := fileguard.ReadRegularFile(path, maxHostCAFileBytes)
		if err != nil {
			return fmt.Errorf("read host CA input %s: %w", path, err)
		}
		total += len(body)
		files++
		if total > maxHostCASnapshotBytes || files > maxHostCAFiles {
			return errors.New("host CA discovery exceeds bounded snapshot size")
		}
		if !pool.AppendCertsFromPEM(body) && required {
			return fmt.Errorf("host CA bundle %s has no certificates", path)
		}
		hash.Write([]byte(path))
		hash.Write([]byte{0})
		hash.Write(body)
		return nil
	}
	if err := loadHostCABundle(add); err != nil {
		return systemTrust{}, err
	}
	directories := []string{"/etc/ssl/certs", "/etc/pki/tls/certs"}
	explicitDir := false
	if value := os.Getenv("SSL_CERT_DIR"); value != "" {
		directories = strings.Split(value, ":")
		explicitDir = true
	}
	for _, directory := range directories {
		if err := loadHostCADirectory(directory, explicitDir, diagnostic, add); err != nil {
			return systemTrust{}, err
		}
	}
	var fingerprint [32]byte
	copy(fingerprint[:], hash.Sum(nil))
	return systemTrust{pool: pool, fingerprint: fingerprint}, nil
}

func loadHostCABundle(add func(string, bool) error) error {
	paths := []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/pki/tls/cacert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/cert.pem"}
	explicitFile := os.Getenv("SSL_CERT_FILE")
	if explicitFile != "" {
		paths = []string{explicitFile}
	}
	for _, path := range paths {
		err := add(path, true)
		if errors.Is(err, os.ErrNotExist) && explicitFile == "" {
			continue
		}
		return err
	}
	return nil
}

func loadHostCADirectory(directory string, explicitDir bool, diagnostic Diagnostic, add func(string, bool) error) error {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) && !explicitDir {
		return nil
	}
	if errors.Is(err, os.ErrPermission) && !explicitDir {
		if diagnostic != nil {
			diagnostic("[LDAP-TRUST] optional host CA directory %s is unreadable; using readable host CAs and ldap.tls_ca_file: %v", directory, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("read host CA directory: %w", err)
	}
	if len(entries) > maxHostCAFiles {
		return errors.New("host CA directory exceeds bounded snapshot size")
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if addErr := loadHostCAEntry(filepath.Join(directory, entry.Name()), explicitDir, diagnostic, add); addErr != nil {
			return addErr
		}
	}
	return nil
}

func loadHostCAEntry(name string, explicitDir bool, diagnostic Diagnostic, add func(string, bool) error) error {
	info, err := os.Stat(name) //nolint:gosec // Host trust configuration deliberately allows system CA directories and symlink targets.
	if err != nil {
		// Skip dangling symlinks in default system CA directories (such as
		// /etc/ssl/certs) so one stale link does not break host TLS trust loading.
		if errors.Is(err, os.ErrNotExist) && !explicitDir {
			if diagnostic != nil {
				diagnostic("[LDAP-TRUST] skipping dangling host CA entry %s: %v", name, err)
			}
			return nil
		}
		return fmt.Errorf("inspect host CA input %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	return add(name, false)
}

func (t *Trust) verify(state tls.ConnectionState, host string) error {
	chains, err := t.verifyFullChain(state, host)
	if err != nil {
		return err
	}
	if t.revocation != revocationStrict {
		return nil
	}
	chain := chains[0]
	if len(chain) > ocspDirectChainLen {
		return errors.New("strict LDAP revocation cannot establish intermediate CA revocation from a leaf-only OCSP staple on this platform")
	}
	if len(chain) < ocspDirectChainLen || len(state.OCSPResponse) == 0 {
		return errors.New("strict LDAP revocation requires a valid stapled OCSP response on this platform")
	}
	response, err := ocsp.ParseResponseForCert(state.OCSPResponse, chain[0], chain[1])
	if err != nil {
		return fmt.Errorf("LDAP OCSP validation: %w", err)
	}
	now := time.Now()
	if response.Status != ocsp.Good || response.ThisUpdate.IsZero() || response.ThisUpdate.After(now) || response.NextUpdate.IsZero() || !now.Before(response.NextUpdate) {
		return errors.New("LDAP OCSP response is revoked, unknown, stale or not yet valid")
	}
	return nil
}
