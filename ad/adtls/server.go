package adtls

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ClientVerifyOptions customizes [PreparedTrust.VerifyClient].
type ClientVerifyOptions struct {
	// SkipEKUCheck relaxes ExtKeyUsageClientAuth and leaf KeyUsage checks when
	// true (using ExtKeyUsageAny). Keep false in production.
	SkipEKUCheck bool
}

// ClientVerificationInfo records structured details of server-side mTLS client
// certificate verification.
type ClientVerificationInfo struct {
	RootMode        RootMode `json:"root_mode"`
	AnchorSHA256    string   `json:"anchor_sha256"`
	PolicyPassed    bool     `json:"policy_passed"`
	AllowConfigured bool     `json:"ca_allow_configured"`
	DenyConfigured  bool     `json:"ca_deny_configured"`
}

// VerifyClient verifies a presented client certificate chain against p's root
// pool and CA Allow/Deny selectors at now (defaulting to time.Now when zero).
// It enforces leaf non-CA, validity window, KeyUsageDigitalSignature, and
// ExtKeyUsageClientAuth unless opts.SkipEKUCheck is true.
func (p *PreparedTrust) VerifyClient(
	peerCerts []*x509.Certificate,
	now time.Time,
	opts ClientVerifyOptions,
) (ClientVerificationInfo, error) {
	if p == nil {
		return ClientVerificationInfo{}, errors.New("prepared TLS trust is nil")
	}
	if now.IsZero() {
		now = time.Now()
	}
	info := ClientVerificationInfo{
		RootMode:        p.mode,
		AllowConfigured: len(p.allow) > 0,
		DenyConfigured:  len(p.deny) > 0,
	}
	if len(peerCerts) == 0 || peerCerts[0] == nil {
		return info, errors.New("no TLS client certificate presented")
	}
	leaf := peerCerts[0]
	if !opts.SkipEKUCheck {
		if leaf.IsCA {
			return info, fmt.Errorf("%w: CA certificate cannot be used as a client leaf", ErrClientCertificateInvalid)
		}
		if err := validateLeafConstraints(leaf, ClientCertTLS, now); err != nil {
			return info, err
		}
	}
	verifyOpts := x509.VerifyOptions{
		Roots:         p.CertPool(),
		Intermediates: newIntermediatePool(peerCerts[1:], leaf),
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if opts.SkipEKUCheck {
		verifyOpts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	chains, err := leaf.Verify(verifyOpts)
	if err != nil {
		return info, fmt.Errorf("verify client certificate chain: %w", err)
	}
	anchor, policyErr := enforceCAPolicy(chains, p, now)
	if anchor != nil {
		sum := sha256.Sum256(anchor.Raw)
		info.AnchorSHA256 = hex.EncodeToString(sum[:])
	}
	if policyErr != nil {
		return info, policyErr
	}
	info.PolicyPassed = true
	return info, nil
}

// ServerConfigOptions customizes [ServerTLSConfig].
type ServerConfigOptions struct {
	// MinVersion sets the minimum TLS protocol version (defaults to tls.VersionTLS12;
	// values below tls.VersionTLS12 are rejected).
	MinVersion uint16
	// NextProtos optionally configures ALPN protocols.
	NextProtos []string
	// RequireClientCert selects tls.RequireAndVerifyClientCert when clientTrust
	// is non-nil; when false with non-nil clientTrust, tls.VerifyClientCertIfGiven
	// is used so callers can allow fallback mechanisms (e.g. GSSAPI or IP rules).
	RequireClientCert bool
}

// ServerTLSConfig builds a hardened server [*tls.Config] with TLS 1.2+ floor.
// When clientTrust is non-nil, ClientCAs, ClientAuth, and VerifyConnection are
// configured from it so CA Allow/Deny selectors and leaf constraints are
// enforced during the handshake whenever a client certificate is presented.
func ServerTLSConfig(
	serverCert *tls.Certificate,
	clientTrust *PreparedTrust,
	opts ServerConfigOptions,
) (*tls.Config, error) {
	if serverCert == nil || len(serverCert.Certificate) == 0 {
		return nil, errors.New("server TLS certificate and private key are required")
	}
	if _, err := extractValidSigner(serverCert.PrivateKey); err != nil {
		return nil, errors.New("server TLS certificate and private key are required")
	}
	minVersion := opts.MinVersion
	if minVersion == 0 {
		minVersion = tls.VersionTLS12
	}
	if minVersion < tls.VersionTLS12 {
		return nil, errors.New("TLS MinVersion must be at least TLS 1.2")
	}
	cfg := &tls.Config{
		MinVersion:   minVersion,
		NextProtos:   slices.Clone(opts.NextProtos),
		Certificates: []tls.Certificate{*serverCert},
	}
	if clientTrust != nil {
		cfg.ClientCAs = clientTrust.CertPool()
		if opts.RequireClientCert {
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			cfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return nil
			}
			_, err := clientTrust.VerifyClient(cs.PeerCertificates, time.Time{}, ClientVerifyOptions{})
			return err
		}
	}
	return cfg, nil
}

// ExtractClientPrincipal derives a single client identity string from cert in
// precedence order: Active Directory UPN / PKINIT SAN
// ([ExtractCertificatePrincipals]), EmailAddress SAN, DNSName SAN, then
// Subject CommonName.
func ExtractClientPrincipal(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", errors.New("client certificate is nil")
	}
	if principals, err := ExtractCertificatePrincipals(cert); err == nil && len(principals) > 0 {
		return principals[0], nil
	}
	for _, email := range cert.EmailAddresses {
		if trimmed := strings.TrimSpace(email); trimmed != "" {
			return trimmed, nil
		}
	}
	for _, dnsName := range cert.DNSNames {
		if trimmed := strings.TrimSpace(dnsName); trimmed != "" {
			return trimmed, nil
		}
	}
	if cn := strings.TrimSpace(cert.Subject.CommonName); cn != "" {
		return cn, nil
	}
	return "", errors.New("client certificate has no UPN/PKINIT SAN, email SAN, DNS SAN, or CommonName")
}

// ChainCertificates returns the deduplicated certificates from
// state.PeerCertificates followed by state.VerifiedChains in presentation order.
func ChainCertificates(state tls.ConnectionState) []*x509.Certificate {
	out := make([]*x509.Certificate, 0, len(state.PeerCertificates))
	add := func(cert *x509.Certificate) {
		if cert == nil {
			return
		}
		for _, prev := range out {
			if cert == prev || (len(cert.Raw) > 0 && cert.Equal(prev)) {
				return
			}
		}
		out = append(out, cert)
	}
	for _, cert := range state.PeerCertificates {
		add(cert)
	}
	for _, chain := range state.VerifiedChains {
		for _, cert := range chain {
			add(cert)
		}
	}
	return out
}
