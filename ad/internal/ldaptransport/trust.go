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

	"github.com/otuschhoff/adbind/ad/internal/fileguard"
)

var (
	ErrProtection            = errors.New("LDAP protection failed")
	ErrUnsupportedProtection = errors.New("LDAP confidentiality mode is not implemented")
)

type ProtectionError struct {
	Host string
	Err  error
}

func (e *ProtectionError) Error() string {
	return fmt.Sprintf("LDAP protection failed for %s: %v; check the DC identity, protection mode and enterprise TLS trust (ldap.tls_ca_file adds trusted roots)", e.Host, e.Err)
}
func (e *ProtectionError) Unwrap() error        { return e.Err }
func (e *ProtectionError) Is(target error) bool { return target == ErrProtection }

type Policy struct {
	Protection string
	CAFile     string
	Revocation string
}

// Trust is an immutable generation snapshot. Additional intermediates are
// chain-building material, never automatically promoted to trust anchors.
type Trust struct {
	roots                *x509.CertPool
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

func ValidatePolicy(policy Policy) error {
	if policy.Protection == "tls_gss_seal" {
		return fmt.Errorf("%w: Active Directory does not permit SASL sign/seal over TLS; select tls or gss_seal", ErrUnsupportedProtection)
	}
	if policy.Protection != "" && policy.Protection != "tls" && policy.Protection != "gss_seal" {
		return fmt.Errorf("%w: %s", ErrUnsupportedProtection, policy.Protection)
	}
	if policy.Revocation != "" && policy.Revocation != "none" && policy.Revocation != "strict" {
		return errors.New("ldap.tls_revocation must be none or strict")
	}
	return nil
}

func NewTrust(policy Policy) (*Trust, error) {
	return NewTrustWithDiagnostics(policy, nil)
}

// Diagnostic receives optional trust-loading warnings. It belongs to the
// caller's instance; nil disables diagnostics.
type Diagnostic func(format string, args ...any)

func NewTrustWithDiagnostics(policy Policy, diagnostic Diagnostic) (*Trust, error) {
	if err := ValidatePolicy(policy); err != nil {
		return nil, err
	}
	var body []byte
	if policy.CAFile != "" {
		var err error
		body, err = fileguard.ReadRegularFile(policy.CAFile, 1<<20)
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
		if len(body) == 0 {
			return nil, errors.New("LDAP CA bundle is empty")
		}
		if len(body) > 1<<20 {
			return nil, errors.New("LDAP CA bundle exceeds 1 MiB")
		}
		remaining := bytes.TrimSpace(body)
		for len(remaining) > 0 {
			if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
				return nil, errors.New("LDAP CA bundle contains non-certificate data")
			}
			block, rest := pem.Decode(remaining)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				return nil, errors.New("LDAP CA bundle contains invalid PEM")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("invalid LDAP CA certificate: %w", err)
			}
			if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
				return nil, errors.New("LDAP CA bundle certificates must be signing CAs")
			}
			now := time.Now()
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				return nil, errors.New("additional LDAP CA certificate is expired or not yet valid")
			}
			t.additional = append(t.additional, cert)
			if len(t.additional) > 256 {
				return nil, errors.New("LDAP CA bundle contains too many certificates")
			}
			if bytes.Equal(cert.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(cert) == nil {
				t.roots.AddCert(cert)
			}
			remaining = bytes.TrimSpace(rest)
		}
	}
	hash := sha256.New()
	hash.Write(host.fingerprint[:])
	hash.Write(body)
	hash.Write([]byte(t.revocation))
	copy(t.fingerprint[:], hash.Sum(nil))
	return t, nil
}

func (t *Trust) Fingerprint() [32]byte      { return t.fingerprint }
func (t *Trust) Matches(policy Policy) bool { return t != nil && t.policy == policy }
func (t *Trust) Policy() Policy             { return t.policy }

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
	copy := *t
	copy.policy = policy
	return &copy, nil
}

func (t *Trust) TLSConfig(host string) (*tls.Config, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if t == nil || host == "" || strings.ContainsAny(host, "\x00\r\n/@") {
		return nil, errors.New("LDAP TLS requires a validated server hostname")
	}
	pool := t.roots.Clone()
	for _, certificates := range [][]*x509.Certificate{t.machineIntermediates, t.additional} {
		for _, certificate := range certificates {
			pool.AddCert(certificate)
		}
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
	return state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: t.roots, Intermediates: intermediates, DNSName: host})
}
