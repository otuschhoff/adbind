package adtls

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	// ErrFeatureUnavailable indicates a TLS trust policy combination that is not
	// supported on the current platform (for example, ExpiredServerCertificateGrace
	// with native Windows/macOS system roots).
	ErrFeatureUnavailable = errors.New("TLS trust feature unavailable on this platform")
	// ErrCAPolicyRejected indicates that a verified or presented certificate chain
	// was rejected by configured Allow or Deny CA selectors.
	ErrCAPolicyRejected = errors.New("server certificate chain rejected by CA policy")
)

const (
	selectorAliasSHA256 = "sha256"
	expiryGraceBackdate = time.Second
)

// RootMode selects how [ServerTrust] combines OS system roots and explicit CAs.
type RootMode string

const (
	// RootsSystem trusts the OS system root store.
	RootsSystem RootMode = "system"
	// RootsAppend trusts the OS system root store plus Certificates.
	RootsAppend RootMode = "append"
	// RootsReplace trusts only Certificates, ignoring OS system roots.
	RootsReplace RootMode = "replace"
)

// CASelectorKind identifies whether a [CASelector] matches a CA certificate's
// full DER SHA-256 or its SubjectPublicKeyInfo SHA-256.
type CASelectorKind string

const (
	// CACertificateSHA256 matches sha256(cert.Raw).
	CACertificateSHA256 CASelectorKind = "cert-sha256"
	// CASPKISHA256 matches sha256(cert.RawSubjectPublicKeyInfo).
	CASPKISHA256 CASelectorKind = "spki-sha256"
)

// CASelector identifies a CA certificate or SPKI by SHA-256 digest.
type CASelector struct {
	Kind   CASelectorKind
	Digest [32]byte
}

// String formats s as "<kind>:<lowercase hex>".
func (s CASelector) String() string {
	return string(s.Kind) + ":" + hex.EncodeToString(s.Digest[:])
}

// Matches reports whether cert satisfies selector s.
func (s CASelector) Matches(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	switch s.Kind {
	case CACertificateSHA256:
		return sha256.Sum256(cert.Raw) == s.Digest
	case CASPKISHA256:
		return sha256.Sum256(cert.RawSubjectPublicKeyInfo) == s.Digest
	default:
		return false
	}
}

// ParseCASelector parses a CA selector string of the form
// "cert-sha256:<64 hex>", "sha256:<64 hex>" (alias for cert-sha256), or
// "spki-sha256:<64 hex>". Colons and whitespace inside the hex digest are
// ignored.
func ParseCASelector(raw string) (CASelector, error) {
	trimmed := strings.TrimSpace(raw)
	prefix, rest, ok := strings.Cut(trimmed, ":")
	if !ok {
		return CASelector{}, fmt.Errorf("invalid CA selector %q: expected <kind>:<sha256>", raw)
	}
	var kind CASelectorKind
	switch strings.ToLower(strings.TrimSpace(prefix)) {
	case selectorAliasSHA256, string(CACertificateSHA256):
		kind = CACertificateSHA256
	case string(CASPKISHA256):
		kind = CASPKISHA256
	default:
		return CASelector{}, fmt.Errorf("unsupported CA selector kind %q", prefix)
	}
	var hexBuf [sha256.Size * 2]byte
	n := 0
	for i := range len(rest) {
		ch := rest[i]
		if ch == ':' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			continue
		}
		if n >= len(hexBuf) {
			return CASelector{}, fmt.Errorf("invalid SHA-256 digest in CA selector %q", raw)
		}
		hexBuf[n] = ch
		n++
	}
	if n != len(hexBuf) {
		return CASelector{}, fmt.Errorf("invalid SHA-256 digest in CA selector %q", raw)
	}
	var digest [32]byte
	if _, err := hex.Decode(digest[:], hexBuf[:]); err != nil {
		return CASelector{}, fmt.Errorf("invalid SHA-256 digest in CA selector %q", raw)
	}
	return CASelector{Kind: kind, Digest: digest}, nil
}

// ServerTrust configures server TLS certificate verification policy.
type ServerTrust struct {
	Mode                            RootMode
	Certificates                    [][]byte
	Allow                           []CASelector
	Deny                            []CASelector
	ExpiredServerCertificateGrace   time.Duration
	InsecureAllowUnverifiableIssuer bool
}

// PreparedTrust is an immutable, concurrency-safe compiled [ServerTrust]
// snapshot caching the active [*x509.CertPool] and verification policy.
type PreparedTrust struct {
	mode            RootMode
	pool            *x509.CertPool
	allow           []CASelector
	deny            []CASelector
	expiryGrace     time.Duration
	allowUnverified bool
}

// PrepareTrust validates trust, enforces signing-CA constraints on all
// configured Certificates (IsCA && BasicConstraintsValid && KeyUsageCertSign),
// and builds an immutable, concurrency-safe [*PreparedTrust].
func PrepareTrust(trust ServerTrust) (*PreparedTrust, error) {
	mode := trust.Mode
	if mode == "" {
		mode = RootsSystem
	}
	if mode != RootsSystem && mode != RootsAppend && mode != RootsReplace {
		return nil, fmt.Errorf("unsupported root mode %q", mode)
	}
	if trust.ExpiredServerCertificateGrace < 0 {
		return nil, errors.New("ExpiredServerCertificateGrace must be non-negative")
	}
	if trust.ExpiredServerCertificateGrace > 0 && mode != RootsReplace &&
		(runtime.GOOS == "windows" || runtime.GOOS == "darwin") {
		return nil, fmt.Errorf("%w: ExpiredServerCertificateGrace requires RootsReplace on %s", ErrFeatureUnavailable, runtime.GOOS)
	}
	if (mode == RootsAppend || mode == RootsReplace) && len(trust.Certificates) == 0 {
		return nil, fmt.Errorf("root mode %q requires at least one CA certificate", mode)
	}
	if err := validateSelectors(trust.Allow, "allow"); err != nil {
		return nil, err
	}
	if err := validateSelectors(trust.Deny, "deny"); err != nil {
		return nil, err
	}

	parsed, err := parseSigningCAs(trust.Certificates)
	if err != nil {
		return nil, err
	}
	pool, err := buildRootPool(mode, parsed)
	if err != nil {
		return nil, err
	}
	return &PreparedTrust{
		mode:            mode,
		pool:            pool,
		allow:           slices.Clone(trust.Allow),
		deny:            slices.Clone(trust.Deny),
		expiryGrace:     trust.ExpiredServerCertificateGrace,
		allowUnverified: trust.InsecureAllowUnverifiableIssuer,
	}, nil
}

// CertPool returns a cloned [*x509.CertPool] suitable for callers (such as
// Kerberos PKINIT KDC verification) that need the prepared trust anchors.
func (p *PreparedTrust) CertPool() *x509.CertPool {
	if p == nil || p.pool == nil {
		return nil
	}
	return p.pool.Clone()
}

// HasCustomPolicy reports whether p configures policy rules beyond root anchor
// selection (Allow/Deny CA selectors, ExpiredServerCertificateGrace, or
// InsecureAllowUnverifiableIssuer).
func (p *PreparedTrust) HasCustomPolicy() bool {
	if p == nil {
		return false
	}
	return len(p.allow) > 0 || len(p.deny) > 0 || p.expiryGrace > 0 || p.allowUnverified
}

func validateSelectors(selectors []CASelector, label string) error {
	for i, s := range selectors {
		if s.Kind != CACertificateSHA256 && s.Kind != CASPKISHA256 {
			return fmt.Errorf("%s CA selector %d has unsupported kind %q", label, i, s.Kind)
		}
	}
	return nil
}

func parseSigningCAs(rawCerts [][]byte) ([]*x509.Certificate, error) {
	if len(rawCerts) == 0 {
		return nil, nil
	}
	parsed := make([]*x509.Certificate, 0, len(rawCerts))
	for i, der := range rawCerts {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("parse CA certificate %d: %w", i+1, err)
		}
		if !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, fmt.Errorf("CA certificate %d (%s) is not a valid signing CA", i+1, cert.Subject.String())
		}
		parsed = append(parsed, cert)
	}
	return parsed, nil
}

func buildRootPool(mode RootMode, parsed []*x509.Certificate) (*x509.CertPool, error) {
	switch mode {
	case RootsSystem:
		pool, err := x509.SystemCertPool()
		if err != nil {
			if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
				return nil, nil // Nil RootCAs delegates to OS verifier.
			}
			return nil, fmt.Errorf("load system root pool: %w", err)
		}
		return pool, nil
	case RootsAppend:
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("load system root pool for append: %w", err)
		}
		for _, c := range parsed {
			pool.AddCert(c)
		}
		return pool, nil
	case RootsReplace:
		pool := x509.NewCertPool()
		for _, c := range parsed {
			pool.AddCert(c)
		}
		return pool, nil
	default:
		return nil, fmt.Errorf("unsupported root mode %q", mode)
	}
}

// ConfigOptions customizes [TLSConfig].
type ConfigOptions struct {
	// MinVersion sets the TLS version floor (defaults to tls.VersionTLS12;
	// values below tls.VersionTLS12 are rejected).
	MinVersion uint16
	NextProtos []string
	// Now optionally overrides the clock used for certificate validity checks.
	Now func() time.Time
	// Warn optionally receives human-readable warnings when relaxed trust
	// exceptions (expiry grace or unverifiable issuer) are used.
	Warn func(string)
}

// ServerVerificationInfo records structured details of server TLS verification.
type ServerVerificationInfo struct {
	RootMode                  RootMode
	AnchorSHA256              string
	Trusted                   bool
	PolicyPassed              bool
	AllowConfigured           bool
	DenyConfigured            bool
	ExpiryGrace               time.Duration
	ExpiredLeafAge            time.Duration
	IssuerExceptionConfigured bool
	ExpiryExceptionUsed       bool
	IssuerExceptionUsed       bool
}

// HandshakeEvidence records thread-safe TLS handshake verification outcomes
// and client-certificate presentation status for the most recent handshake
// performed with its paired [*tls.Config]. Callers that need isolated evidence
// across concurrent connections should call [TLSConfig] per connection.
type HandshakeEvidence struct {
	mu         sync.RWMutex
	server     ServerVerificationInfo
	peerCert   *CertificateInfo
	clientReq  bool
	clientPres bool
	clientCert *CertificateInfo
}

// ServerVerification returns a copy of the recorded server verification info.
func (e *HandshakeEvidence) ServerVerification() ServerVerificationInfo {
	if e == nil {
		return ServerVerificationInfo{}
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.server
}

// PeerCertificate returns a copy of the verified server leaf certificate info.
func (e *HandshakeEvidence) PeerCertificate() *CertificateInfo {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.peerCert == nil {
		return nil
	}
	cp := *e.peerCert
	return &cp
}

// ClientCertificateRequested reports whether the server sent a CertificateRequest.
func (e *HandshakeEvidence) ClientCertificateRequested() bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.clientReq
}

// ClientCertificatePresented reports whether a client certificate was presented.
func (e *HandshakeEvidence) ClientCertificatePresented() bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.clientPres
}

// ClientCertificate returns a copy of the presented client certificate info.
func (e *HandshakeEvidence) ClientCertificate() *CertificateInfo {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.clientCert == nil {
		return nil
	}
	cp := *e.clientCert
	return &cp
}

// TLSConfig constructs a hardened [*tls.Config] and [*HandshakeEvidence] for
// serverName using trust and optional clientCert. It enforces TLS 1.2+,
// verifies server hostname, chains, CA allow/deny selectors, and any explicit
// trust exceptions inside VerifyConnection, and validates clientCert before
// presenting it via GetClientCertificate.
func TLSConfig(
	serverName string,
	trust *PreparedTrust,
	clientCert *tls.Certificate,
	opts ConfigOptions,
) (*tls.Config, *HandshakeEvidence, error) {
	serverName = strings.TrimSpace(serverName)
	if serverName == "" {
		return nil, nil, errors.New("TLSConfig requires a non-empty serverName")
	}
	if trust == nil {
		return nil, nil, errors.New("TLSConfig requires a non-nil PreparedTrust")
	}
	minVer := opts.MinVersion
	if minVer == 0 {
		minVer = tls.VersionTLS12
	}
	if minVer < tls.VersionTLS12 {
		return nil, nil, fmt.Errorf("TLS MinVersion 0x%04x is below TLS 1.2", minVer)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var clonedClient *tls.Certificate
	if clientCert != nil {
		var err error
		clonedClient, err = CloneClientCertificate(clientCert)
		if err != nil {
			return nil, nil, fmt.Errorf("prepare client certificate: %w", err)
		}
		if err := ValidateClientCertificate(clonedClient, ClientCertTLS, nowFn()); err != nil {
			return nil, nil, fmt.Errorf("validate client certificate: %w", err)
		}
	}

	evidence := &HandshakeEvidence{
		server: ServerVerificationInfo{
			RootMode:                  trust.mode,
			AllowConfigured:           len(trust.allow) > 0,
			DenyConfigured:            len(trust.deny) > 0,
			ExpiryGrace:               trust.expiryGrace,
			IssuerExceptionConfigured: trust.allowUnverified,
		},
	}

	useCustomVerify := trust.expiryGrace > 0 || trust.allowUnverified || opts.Now != nil
	cfg := &tls.Config{
		MinVersion:         minVer,
		ServerName:         serverName,
		NextProtos:         slices.Clone(opts.NextProtos),
		InsecureSkipVerify: useCustomVerify, //nolint:gosec // VerifyConnection performs full x509 verification when custom policy/clock is active.
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyServerConnection(cs, serverName, trust, useCustomVerify, nowFn(), opts.Warn, evidence)
		},
	}
	if !useCustomVerify {
		cfg.RootCAs = trust.pool
	}
	if clonedClient != nil {
		getter := ClientCertificateGetter(clonedClient, nowFn)
		cfg.GetClientCertificate = func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return selectClientCertificate(req, getter, evidence)
		}
	}
	return cfg, evidence, nil
}

func selectClientCertificate(
	req *tls.CertificateRequestInfo,
	getter func(*tls.CertificateRequestInfo) (*tls.Certificate, error),
	evidence *HandshakeEvidence,
) (*tls.Certificate, error) {
	evidence.mu.Lock()
	evidence.clientReq = true
	evidence.mu.Unlock()

	cert, err := getter(req)
	if err != nil {
		return nil, err
	}

	evidence.mu.Lock()
	evidence.clientPres = true
	evidence.clientCert = DescribeCertificate(cert.Leaf)
	evidence.mu.Unlock()
	return cert, nil
}

func verifyServerConnection(
	cs tls.ConnectionState,
	serverName string,
	trust *PreparedTrust,
	useCustomVerify bool,
	now time.Time,
	warn func(string),
	evidence *HandshakeEvidence,
) error {
	// Reset per-handshake client-cert evidence before GetClientCertificate runs.
	evidence.mu.Lock()
	evidence.clientReq = false
	evidence.clientPres = false
	evidence.clientCert = nil
	evidence.mu.Unlock()

	if len(cs.PeerCertificates) == 0 {
		return errors.New("server presented no TLS certificates")
	}
	leaf := cs.PeerCertificates[0]
	info := ServerVerificationInfo{
		RootMode:                  trust.mode,
		AllowConfigured:           len(trust.allow) > 0,
		DenyConfigured:            len(trust.deny) > 0,
		ExpiryGrace:               trust.expiryGrace,
		IssuerExceptionConfigured: trust.allowUnverified,
	}

	var chains [][]*x509.Certificate
	var err error
	if !useCustomVerify && len(cs.VerifiedChains) > 0 {
		chains = cs.VerifiedChains
		info.Trusted = true
	} else {
		intermediates := x509.NewCertPool()
		for _, ic := range cs.PeerCertificates[1:] {
			intermediates.AddCert(ic)
		}
		chains, err = verifyPeerChains(leaf, serverName, trust, intermediates, now, &info, warn)
		if err != nil {
			recordServerEvidence(evidence, leaf, info)
			return err
		}
	}

	anchor, policyErr := enforceCAPolicy(chains, cs.PeerCertificates, trust, info.IssuerExceptionUsed)
	if anchor != nil {
		sum := sha256.Sum256(anchor.Raw)
		info.AnchorSHA256 = hex.EncodeToString(sum[:])
	}
	if policyErr != nil {
		recordServerEvidence(evidence, leaf, info)
		return policyErr
	}
	info.PolicyPassed = true
	recordServerEvidence(evidence, leaf, info)
	return nil
}

func verifyPeerChains(
	leaf *x509.Certificate,
	serverName string,
	trust *PreparedTrust,
	intermediates *x509.CertPool,
	now time.Time,
	info *ServerVerificationInfo,
	warn func(string),
) ([][]*x509.Certificate, error) {
	verifyOpts := x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         trust.pool,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	chains, err := leaf.Verify(verifyOpts)
	if err == nil {
		info.Trusted = true
		return chains, nil
	}
	if graceChains, ok := verifyWithExpiryGrace(leaf, serverName, trust, verifyOpts, err, now, info, warn); ok {
		return graceChains, nil
	}
	if trust.allowUnverified && isUnknownAuthorityError(err) {
		if unvErr := verifyWithUnverifiableIssuer(leaf, serverName, trust, err, now, info, warn); unvErr != nil {
			return nil, unvErr
		}
		return nil, nil
	}
	return nil, fmt.Errorf("verify server certificate for %q: %w", serverName, err)
}

func verifyWithExpiryGrace(
	leaf *x509.Certificate,
	serverName string,
	trust *PreparedTrust,
	verifyOpts x509.VerifyOptions,
	verifyErr error,
	now time.Time,
	info *ServerVerificationInfo,
	warn func(string),
) ([][]*x509.Certificate, bool) {
	if trust.expiryGrace <= 0 || !isExpiredLeafError(verifyErr, leaf, now) {
		return nil, false
	}
	age := now.Sub(leaf.NotAfter)
	if age <= 0 || age > trust.expiryGrace {
		return nil, false
	}
	graceTime := leaf.NotAfter.Add(-expiryGraceBackdate)
	if graceTime.Before(leaf.NotBefore) {
		graceTime = leaf.NotBefore
	}
	graceOpts := verifyOpts
	graceOpts.CurrentTime = graceTime
	graceChains, gErr := leaf.Verify(graceOpts)
	if gErr != nil {
		return nil, false
	}
	info.Trusted = true
	info.ExpiryExceptionUsed = true
	info.ExpiredLeafAge = age
	emitWarning(warn, fmt.Sprintf("accepted expired server certificate for %s within grace window (%s expired)", serverName, age.Round(time.Second)))
	return graceChains, true
}

func verifyWithUnverifiableIssuer(
	leaf *x509.Certificate,
	serverName string,
	trust *PreparedTrust,
	verifyErr error,
	now time.Time,
	info *ServerVerificationInfo,
	warn func(string),
) error {
	if hostErr := leaf.VerifyHostname(serverName); hostErr != nil {
		return fmt.Errorf("verify server hostname %q: %w", serverName, hostErr)
	}
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("verify server certificate validity: %w", verifyErr)
	}
	if now.After(leaf.NotAfter) {
		age := now.Sub(leaf.NotAfter)
		if trust.expiryGrace <= 0 || age > trust.expiryGrace {
			return fmt.Errorf("verify server certificate validity: %w", verifyErr)
		}
		info.ExpiryExceptionUsed = true
		info.ExpiredLeafAge = age
	}
	info.IssuerExceptionUsed = true
	emitWarning(warn, fmt.Sprintf("accepted server certificate for %s with unverifiable issuer (InsecureAllowUnverifiableIssuer)", serverName))
	return nil
}

func isExpiredLeafError(err error, leaf *x509.Certificate, now time.Time) bool {
	var certErr x509.CertificateInvalidError
	return errors.As(err, &certErr) && certErr.Reason == x509.Expired && now.After(leaf.NotAfter)
}

func isUnknownAuthorityError(err error) bool {
	var unknownErr x509.UnknownAuthorityError
	return errors.As(err, &unknownErr)
}

func enforceCAPolicy(
	chains [][]*x509.Certificate,
	peerCerts []*x509.Certificate,
	trust *PreparedTrust,
	issuerExceptionUsed bool,
) (*x509.Certificate, error) {
	if issuerExceptionUsed {
		return enforceUnverifiedCAPolicy(peerCerts, trust)
	}
	var firstAnchor *x509.Certificate
	for _, chain := range chains {
		if len(chain) == 0 {
			continue
		}
		anchor := chain[len(chain)-1]
		if firstAnchor == nil {
			firstAnchor = anchor
		}
		if chainMatchesAnySelector(chain, trust.deny) {
			continue
		}
		if len(trust.allow) == 0 || chainMatchesAnySelector(chain, trust.allow) {
			return anchor, nil
		}
	}
	if len(trust.deny) > 0 {
		return firstAnchor, fmt.Errorf("%w: matched denied CA or no permitted chain", ErrCAPolicyRejected)
	}
	return firstAnchor, fmt.Errorf("%w: did not match any allowed CA selector", ErrCAPolicyRejected)
}

func enforceUnverifiedCAPolicy(peerCerts []*x509.Certificate, trust *PreparedTrust) (*x509.Certificate, error) {
	if chainMatchesAnySelector(peerCerts, trust.deny) {
		return nil, fmt.Errorf("%w: matched denied CA selector", ErrCAPolicyRejected)
	}
	if len(trust.allow) > 0 && !chainMatchesAnySelector(peerCerts, trust.allow) {
		return nil, fmt.Errorf("%w: did not match any allowed CA selector", ErrCAPolicyRejected)
	}
	if len(peerCerts) > 0 {
		return peerCerts[len(peerCerts)-1], nil
	}
	return nil, nil
}

func chainMatchesAnySelector(chain []*x509.Certificate, selectors []CASelector) bool {
	if len(selectors) == 0 {
		return false
	}
	for _, cert := range chain {
		if matchesAnySelector(cert, selectors) {
			return true
		}
	}
	return false
}

func matchesAnySelector(cert *x509.Certificate, selectors []CASelector) bool {
	for _, s := range selectors {
		if s.Matches(cert) {
			return true
		}
	}
	return false
}

func recordServerEvidence(evidence *HandshakeEvidence, leaf *x509.Certificate, info ServerVerificationInfo) {
	evidence.mu.Lock()
	evidence.server = info
	evidence.peerCert = DescribeCertificate(leaf)
	evidence.mu.Unlock()
}

func emitWarning(warn func(string), msg string) {
	if warn != nil {
		warn(msg)
	}
}
