package ldaptransport

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/otuschhoff/adbind/ad/internal/fileguard"
)

const (
	protectionUnsupportedTLSGSSSeal = "tls_gss_seal"
	revocationNone                  = "none"
	revocationStrict                = "strict"
	pemCertBeginHeader              = "-----BEGIN CERTIFICATE-----"
	pemCertBlockType                = "CERTIFICATE"
)

var (
	// ErrProtection identifies LDAP connection protection failures.
	ErrProtection = errors.New("LDAP protection failed")
	// ErrUnsupportedProtection identifies unsupported confidentiality modes.
	ErrUnsupportedProtection = errors.New("LDAP confidentiality mode is not implemented")
)

// ProtectionError describes a protection failure for a particular LDAP host.
type ProtectionError struct {
	Host string
	Err  error
}

func (e *ProtectionError) Error() string {
	return fmt.Sprintf("LDAP protection failed for %s: %v; check the DC identity, protection mode and enterprise TLS trust (ldap.tls_ca_file adds trusted roots)", e.Host, e.Err)
}
func (e *ProtectionError) Unwrap() error { return e.Err }

// Is reports whether target identifies the LDAP protection failure category.
func (e *ProtectionError) Is(target error) bool { return target == ErrProtection }

// Policy selects LDAP protection, additional trust and certificate revocation checks.
type Policy struct {
	Protection string
	CAFile     string
	Revocation string
}

// Trust is an immutable generation snapshot. Additional intermediates are
// chain-building material, never automatically promoted to trust anchors.
type Trust struct {
	roots                *x509.CertPool
	tlsRoots             *x509.CertPool
	machineRoots         []*x509.Certificate
	machineIntermediates []*x509.Certificate
	nativeRoots          [][]byte
	nativeIntermediates  [][]byte
	additional           []*x509.Certificate
	revocation           string
	fingerprint          [32]byte
	policy               Policy
}

type systemTrust struct {
	pool                             *x509.CertPool
	roots, intermediates             []*x509.Certificate
	nativeRoots, nativeIntermediates [][]byte
	fingerprint                      [32]byte
}

// ValidatePolicy checks that the requested protection and revocation modes are supported.
func ValidatePolicy(policy Policy) error {
	if policy.Protection == protectionUnsupportedTLSGSSSeal {
		return fmt.Errorf("%w: Active Directory does not permit SASL sign/seal over TLS; select tls or gss_seal", ErrUnsupportedProtection)
	}
	if policy.Protection != "" && policy.Protection != protectionTLS && policy.Protection != protectionGSSSeal {
		return fmt.Errorf("%w: %s", ErrUnsupportedProtection, policy.Protection)
	}
	if policy.Revocation != "" && policy.Revocation != revocationNone && policy.Revocation != revocationStrict {
		return errors.New("ldap.tls_revocation must be none or strict")
	}
	return nil
}

// NewTrust loads the host trust snapshot and any configured additional CA file.
func NewTrust(policy Policy) (*Trust, error) {
	return NewTrustWithDiagnostics(policy, nil)
}

// Diagnostic receives optional trust-loading warnings. It belongs to the
// caller's instance; nil disables diagnostics.
type Diagnostic func(format string, args ...any)

const (
	maxAdditionalCABundleBytes = 1 << 20
	maxAdditionalCACerts       = 256
)

// NewTrustWithDiagnostics loads a trust snapshot and reports optional host trust warnings.
func NewTrustWithDiagnostics(policy Policy, diagnostic Diagnostic) (*Trust, error) {
	if err := ValidatePolicy(policy); err != nil {
		return nil, err
	}
	var body []byte
	if policy.CAFile != "" {
		var err error
		body, err = fileguard.ReadRegularFile(policy.CAFile, maxAdditionalCABundleBytes)
		if err != nil {
			return nil, fmt.Errorf("cannot read additional LDAP CA bundle: %w", err)
		}
	}
	return NewTrustFromPEMWithDiagnostics(policy, body, diagnostic)
}

// NewTrustFromPEM binds the validated file bytes to the generation fingerprint.
func NewTrustFromPEM(policy Policy, body []byte) (*Trust, error) {
	return NewTrustFromPEMWithDiagnostics(policy, body, nil)
}

// NewTrustFromPEMWithDiagnostics loads a trust snapshot with the supplied CA bytes and optional host trust warnings.
func NewTrustFromPEMWithDiagnostics(policy Policy, body []byte, diagnostic Diagnostic) (*Trust, error) {
	if err := ValidatePolicy(policy); err != nil {
		return nil, err
	}
	host, err := systemRoots(diagnostic)
	if err != nil {
		return nil, fmt.Errorf("cannot load host LDAP trust: %w", err)
	}
	t := &Trust{roots: host.pool, machineRoots: host.roots, machineIntermediates: host.intermediates, nativeRoots: host.nativeRoots, nativeIntermediates: host.nativeIntermediates, revocation: policy.Revocation, policy: policy}
	if policy.CAFile != "" || len(body) > 0 {
		if loadErr := t.loadAdditionalCAs(body); loadErr != nil {
			return nil, loadErr
		}
	}
	// Pre-build the combined TLS handshake CertPool once on this immutable
	// snapshot so per-dial TLSConfig calls only clone rather than re-indexing
	// intermediates and additional CAs on every connection.
	t.tlsRoots = buildTLSRootPool(t.roots, t.machineIntermediates, t.additional)
	hash := sha256.New()
	hash.Write(host.fingerprint[:])
	hash.Write(body)
	hash.Write([]byte(t.revocation))
	copy(t.fingerprint[:], hash.Sum(nil))
	return t, nil
}

func buildTLSRootPool(roots *x509.CertPool, intermediates, additional []*x509.Certificate) *x509.CertPool {
	var pool *x509.CertPool
	if roots != nil {
		pool = roots.Clone()
	} else {
		pool = x509.NewCertPool()
	}
	for _, certificates := range [][]*x509.Certificate{intermediates, additional} {
		for _, certificate := range certificates {
			pool.AddCert(certificate)
		}
	}
	return pool
}

func (t *Trust) loadAdditionalCAs(body []byte) error {
	if len(body) == 0 {
		return errors.New("LDAP CA bundle is empty")
	}
	if len(body) > maxAdditionalCABundleBytes {
		return errors.New("LDAP CA bundle exceeds 1 MiB")
	}
	for remaining := bytes.TrimSpace(body); len(remaining) > 0; {
		cert, rest, err := decodeAdditionalCA(remaining)
		if err != nil {
			return err
		}
		t.additional = append(t.additional, cert)
		if len(t.additional) > maxAdditionalCACerts {
			return errors.New("LDAP CA bundle contains too many certificates")
		}
		if isSelfSignedCA(cert) {
			t.roots.AddCert(cert)
		}
		remaining = bytes.TrimSpace(rest)
	}
	return nil
}

func decodeAdditionalCA(body []byte) (*x509.Certificate, []byte, error) {
	if !bytes.HasPrefix(body, []byte(pemCertBeginHeader)) {
		return nil, nil, errors.New("LDAP CA bundle contains non-certificate data")
	}
	block, rest := pem.Decode(body)
	if block == nil || block.Type != pemCertBlockType || len(block.Headers) != 0 {
		return nil, nil, errors.New("LDAP CA bundle contains invalid PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid LDAP CA certificate: %w", err)
	}
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, errors.New("LDAP CA bundle certificates must be signing CAs")
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return nil, nil, errors.New("additional LDAP CA certificate is expired or not yet valid")
	}
	return cert, rest, nil
}

func isSelfSignedCA(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(cert) == nil
}

// Fingerprint identifies the host trust, supplied CA bytes and revocation mode.
func (t *Trust) Fingerprint() [32]byte {
	if t == nil {
		return [32]byte{}
	}
	return t.fingerprint
}

// Matches reports whether the snapshot was configured with policy.
func (t *Trust) Matches(policy Policy) bool { return t != nil && t.policy == policy }

// Policy returns the policy associated with the snapshot.
func (t *Trust) Policy() Policy {
	if t == nil {
		return Policy{}
	}
	return t.policy
}

// WithProtection retains the exact validated trust generation for independent
// machine channels. Password channels still use its verified TLS configuration.
func (t *Trust) WithProtection(protection string) (*Trust, error) {
	if t == nil {
		return nil, errors.New("machine protection requires a validated trust snapshot")
	}
	policy := t.policy
	policy.Protection = protection
	if err := ValidatePolicy(policy); err != nil {
		return nil, err
	}
	snapshot := *t
	snapshot.policy = policy
	return &snapshot, nil
}

// TLSConfig creates a TLS configuration that verifies the specified LDAP host.
func (t *Trust) TLSConfig(host string) (*tls.Config, error) {
	if strings.ContainsFunc(host, unicode.IsControl) {
		return nil, errors.New("LDAP TLS requires a validated server hostname")
	}
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if t == nil || (t.tlsRoots == nil && t.roots == nil) || host == "" ||
		strings.ContainsAny(host, "/@") || strings.ContainsFunc(host, unicode.IsSpace) {
		return nil, errors.New("LDAP TLS requires a validated server hostname")
	}
	var pool *x509.CertPool
	if t.tlsRoots != nil {
		pool = t.tlsRoots.Clone()
	} else {
		pool = buildTLSRootPool(t.roots, t.machineIntermediates, t.additional)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: pool,
		VerifyConnection: func(state tls.ConnectionState) error {
			if err := t.verify(state, host); err != nil {
				return &ProtectionError{Host: host, Err: err}
			}
			return nil
		},
	}, nil
}

// TLS's initial verifier can terminate at supplied chain material; the
// mandatory callback rebuilds against actual roots before accepting the peer.
func (t *Trust) verifyFullChain(state tls.ConnectionState, host string) ([][]*x509.Certificate, error) {
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("LDAP TLS peer did not supply a certificate")
	}
	intermediates := x509.NewCertPool()
	for _, certificates := range [][]*x509.Certificate{state.PeerCertificates[1:], t.machineIntermediates, t.additional} {
		for _, certificate := range certificates {
			intermediates.AddCert(certificate)
		}
	}
	return state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: t.roots, Intermediates: intermediates, DNSName: host}) //nolint:wrapcheck // Preserve the original x509 error returned in ProtectionError.
}
