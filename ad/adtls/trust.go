package adtls

import (
	"bytes"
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
	// with native Windows/macOS/iOS system roots).
	ErrFeatureUnavailable = errors.New("TLS trust feature unavailable on this platform")
	// ErrCAPolicyRejected indicates that a verified or presented certificate chain
	// was rejected by configured Allow or Deny CA selectors or CA validity checks.
	ErrCAPolicyRejected = errors.New("server certificate chain rejected by CA policy")
)

const (
	selectorAliasSHA256            = "sha256"
	selectorAliasCertificateSHA256 = "certificate-sha256"
	leafGraceMargin                = time.Nanosecond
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
	Digest [sha256.Size]byte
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
// "cert-sha256:<64 hex>", "certificate-sha256:<64 hex>" or "sha256:<64 hex>"
// (aliases for cert-sha256), or "spki-sha256:<64 hex>". Colons and whitespace
// inside the hex digest are ignored.
func ParseCASelector(raw string) (CASelector, error) {
	trimmed := strings.TrimSpace(raw)
	prefix, rest, ok := strings.Cut(trimmed, ":")
	if !ok {
		return CASelector{}, fmt.Errorf("invalid CA selector %q: expected <kind>:<sha256>", raw)
	}
	var kind CASelectorKind
	switch strings.ToLower(strings.TrimSpace(prefix)) {
	case selectorAliasSHA256, selectorAliasCertificateSHA256, string(CACertificateSHA256):
		kind = CACertificateSHA256
	case string(CASPKISHA256):
		kind = CASPKISHA256
	default:
		return CASelector{}, fmt.Errorf("unsupported CA selector kind %q", prefix)
	}
	digest, err := parseSHA256Digest(rest, raw)
	if err != nil {
		return CASelector{}, err
	}
	return CASelector{Kind: kind, Digest: digest}, nil
}

func parseSHA256Digest(hexInput, display string) ([sha256.Size]byte, error) {
	var hexBuf [sha256.Size * 2]byte
	n := 0
	for i := range len(hexInput) {
		ch := hexInput[i]
		if ch == ':' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			continue
		}
		if n >= len(hexBuf) {
			return [sha256.Size]byte{}, fmt.Errorf("invalid SHA-256 digest in CA selector %q", display)
		}
		hexBuf[n] = ch
		n++
	}
	if n != len(hexBuf) {
		return [sha256.Size]byte{}, fmt.Errorf("invalid SHA-256 digest in CA selector %q", display)
	}
	var digest [sha256.Size]byte
	if _, err := hex.Decode(digest[:], hexBuf[:]); err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("invalid SHA-256 digest in CA selector %q", display)
	}
	return digest, nil
}

// ParseCASelectorLists parses four lists of bare hex SHA-256 digests
// (optional colons and whitespace allowed) into validated allow and deny
// [CASelector] slices.
func ParseCASelectorLists(allowCert, denyCert, allowSPKI, denySPKI []string) ([]CASelector, []CASelector, error) {
	allow, err := parseBareSelectorLists(allowCert, allowSPKI)
	if err != nil {
		return nil, nil, err
	}
	deny, err := parseBareSelectorLists(denyCert, denySPKI)
	if err != nil {
		return nil, nil, err
	}
	return allow, deny, nil
}

func parseBareSelectorLists(certDigests, spkiDigests []string) ([]CASelector, error) {
	total := len(certDigests) + len(spkiDigests)
	if total == 0 {
		return nil, nil
	}
	out := make([]CASelector, 0, total)
	for _, raw := range certDigests {
		digest, err := parseSHA256Digest(raw, raw)
		if err != nil {
			return nil, err
		}
		out = append(out, CASelector{Kind: CACertificateSHA256, Digest: digest})
	}
	for _, raw := range spkiDigests {
		digest, err := parseSHA256Digest(raw, raw)
		if err != nil {
			return nil, err
		}
		out = append(out, CASelector{Kind: CASPKISHA256, Digest: digest})
	}
	return out, nil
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
	certDigests     [][sha256.Size]byte
	allow           []CASelector
	deny            []CASelector
	expiryGrace     time.Duration
	allowUnverified bool
}

// PrepareTrust validates trust, enforces signing-CA constraints on all
// configured Certificates (IsCA && BasicConstraintsValid && (KeyUsage == 0 ||
// KeyUsageCertSign)), and builds an immutable, concurrency-safe [*PreparedTrust].
// An empty Mode defaults to [RootsSystem], which rejects non-empty Certificates
// (use [RootsAppend] or [RootsReplace] to supply custom CAs).
func PrepareTrust(trust ServerTrust) (*PreparedTrust, error) {
	mode := trust.Mode
	if mode == "" {
		mode = RootsSystem
	}
	if err := validateTrustOptions(mode, trust); err != nil {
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
	var certDigests [][sha256.Size]byte
	if len(parsed) > 0 {
		certDigests = make([][sha256.Size]byte, len(parsed))
		for i, c := range parsed {
			certDigests[i] = sha256.Sum256(c.Raw)
		}
	}
	return &PreparedTrust{
		mode:            mode,
		pool:            pool,
		certDigests:     certDigests,
		allow:           slices.Clone(trust.Allow),
		deny:            slices.Clone(trust.Deny),
		expiryGrace:     trust.ExpiredServerCertificateGrace,
		allowUnverified: trust.InsecureAllowUnverifiableIssuer,
	}, nil
}

func validateTrustOptions(mode RootMode, trust ServerTrust) error {
	if mode != RootsSystem && mode != RootsAppend && mode != RootsReplace {
		return fmt.Errorf("unsupported root mode %q", mode)
	}
	if trust.ExpiredServerCertificateGrace < 0 {
		return errors.New("ExpiredServerCertificateGrace must be non-negative")
	}
	if trust.ExpiredServerCertificateGrace > 0 && mode != RootsReplace && isNativeSystemVerifierOS() {
		return fmt.Errorf("%w: ExpiredServerCertificateGrace requires RootsReplace on %s", ErrFeatureUnavailable, runtime.GOOS)
	}
	if mode == RootsSystem && len(trust.Certificates) > 0 {
		return errors.New("root mode \"system\" does not accept custom CA certificates; use RootsAppend or RootsReplace")
	}
	if (mode == RootsAppend || mode == RootsReplace) && len(trust.Certificates) == 0 {
		return fmt.Errorf("root mode %q requires at least one CA certificate", mode)
	}
	if err := validateSelectors(trust.Allow, "allow"); err != nil {
		return err
	}
	return validateSelectors(trust.Deny, "deny")
}

func isNativeSystemVerifierOS() bool {
	return runtime.GOOS == "windows" || runtime.GOOS == "darwin" || runtime.GOOS == "ios"
}

func isSigningCA(cert *x509.Certificate) bool {
	return cert != nil && cert.BasicConstraintsValid && cert.IsCA &&
		(cert.KeyUsage == 0 || cert.KeyUsage&x509.KeyUsageCertSign != 0)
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

// Matches reports whether p was compiled from an equivalent [ServerTrust]
// policy (normalizing an empty Mode to [RootsSystem]). Callers can use this to
// reuse a cached [*PreparedTrust] across repeated handshakes.
func (p *PreparedTrust) Matches(trust ServerTrust) bool {
	if p == nil {
		return false
	}
	mode := trust.Mode
	if mode == "" {
		mode = RootsSystem
	}
	if p.mode != mode ||
		p.expiryGrace != trust.ExpiredServerCertificateGrace ||
		p.allowUnverified != trust.InsecureAllowUnverifiableIssuer ||
		len(p.certDigests) != len(trust.Certificates) ||
		!slices.Equal(p.allow, trust.Allow) ||
		!slices.Equal(p.deny, trust.Deny) {
		return false
	}
	for i, der := range trust.Certificates {
		if sha256.Sum256(der) != p.certDigests[i] {
			return false
		}
	}
	return true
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
		copied := slices.Clone(der)
		cert, err := x509.ParseCertificate(copied)
		if err != nil {
			return nil, fmt.Errorf("parse CA certificate %d: %w", i+1, err)
		}
		if !isSigningCA(cert) {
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
			if isNativeSystemVerifierOS() {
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
	// OnVerified optionally runs after server verification and CA policy checks
	// succeed. Returning a non-nil error aborts the TLS handshake.
	OnVerified func(tls.ConnectionState, ServerVerificationInfo) error
}

// ServerVerificationInfo records structured details of server TLS verification.
type ServerVerificationInfo struct {
	RootMode                  RootMode      `json:"root_mode"`
	AnchorSHA256              string        `json:"anchor_sha256"`
	Trusted                   bool          `json:"trusted_issuer"`
	PolicyPassed              bool          `json:"policy_passed"`
	AllowConfigured           bool          `json:"ca_allow_configured"`
	DenyConfigured            bool          `json:"ca_deny_configured"`
	ExpiryGrace               time.Duration `json:"expiry_grace_nanoseconds"`
	ExpiredLeafAge            time.Duration `json:"expired_leaf_age_nanoseconds"`
	IssuerExceptionConfigured bool          `json:"issuer_exception_configured"`
	ExpiryExceptionUsed       bool          `json:"expiry_exception_used"`
	IssuerExceptionUsed       bool          `json:"issuer_exception_used"`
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

// ClientCertificate returns a copy of the configured or presented client
// certificate info (populated immediately at [TLSConfig] construction when a
// client certificate is provided, even if the server never sends a
// CertificateRequest).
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
	var configuredClientInfo *CertificateInfo
	if clientCert != nil {
		var err error
		clonedClient, err = CloneClientCertificate(clientCert)
		if err != nil {
			return nil, nil, fmt.Errorf("prepare client certificate: %w", err)
		}
		if err := ValidateClientCertificate(clonedClient, ClientCertTLS, nowFn()); err != nil {
			return nil, nil, fmt.Errorf("validate client certificate: %w", err)
		}
		configuredClientInfo = DescribeCertificate(clonedClient.Leaf)
	}

	evidence := &HandshakeEvidence{
		server: ServerVerificationInfo{
			RootMode:                  trust.mode,
			AllowConfigured:           len(trust.allow) > 0,
			DenyConfigured:            len(trust.deny) > 0,
			ExpiryGrace:               trust.expiryGrace,
			IssuerExceptionConfigured: trust.allowUnverified,
		},
		clientCert: configuredClientInfo,
	}

	useCustomVerify := trust.expiryGrace > 0 || trust.allowUnverified || opts.Now != nil
	verifier := serverVerifyConfig{
		serverName:           serverName,
		trust:                trust,
		useCustomVerify:      useCustomVerify,
		warn:                 opts.Warn,
		onVerified:           opts.OnVerified,
		configuredClientInfo: configuredClientInfo,
		evidence:             evidence,
	}
	cfg := &tls.Config{
		MinVersion:         minVer,
		ServerName:         serverName,
		NextProtos:         slices.Clone(opts.NextProtos),
		InsecureSkipVerify: useCustomVerify, //nolint:gosec // VerifyConnection performs full x509 verification when custom policy/clock is active.
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifier.verifyConnection(cs, nowFn())
		},
	}
	if !useCustomVerify {
		cfg.RootCAs = trust.pool
	}
	if clonedClient != nil {
		getter := ClientCertificateGetter(clonedClient, nowFn)
		cfg.GetClientCertificate = func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return selectClientCertificate(req, getter, configuredClientInfo, evidence)
		}
	}
	return cfg, evidence, nil
}

type serverVerifyConfig struct {
	serverName           string
	trust                *PreparedTrust
	useCustomVerify      bool
	warn                 func(string)
	onVerified           func(tls.ConnectionState, ServerVerificationInfo) error
	configuredClientInfo *CertificateInfo
	evidence             *HandshakeEvidence
}

func (v *serverVerifyConfig) verifyConnection(cs tls.ConnectionState, now time.Time) error {
	// Reset per-handshake client-cert flags while preserving configured client metadata.
	v.evidence.mu.Lock()
	v.evidence.clientReq = false
	v.evidence.clientPres = false
	v.evidence.clientCert = v.configuredClientInfo
	v.evidence.mu.Unlock()

	info, err := v.trust.verifyPeer(cs.PeerCertificates, cs.VerifiedChains, v.serverName, v.useCustomVerify, now, v.warn)
	var leaf *x509.Certificate
	if len(cs.PeerCertificates) > 0 {
		leaf = cs.PeerCertificates[0]
	}
	recordServerEvidence(v.evidence, leaf, info)
	if err != nil {
		return err
	}
	if v.onVerified != nil {
		return v.onVerified(cs, info)
	}
	return nil
}

func selectClientCertificate(
	req *tls.CertificateRequestInfo,
	getter func(*tls.CertificateRequestInfo) (*tls.Certificate, error),
	configuredClientInfo *CertificateInfo,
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
	if configuredClientInfo != nil {
		evidence.clientCert = configuredClientInfo
	} else {
		evidence.clientCert = DescribeCertificate(cert.Leaf)
	}
	evidence.mu.Unlock()
	return cert, nil
}

// VerifyPeer verifies a server certificate chain against p for serverName at
// now (defaulting to time.Now() when zero), returning structured verification
// evidence without requiring a live TLS socket.
func (p *PreparedTrust) VerifyPeer(peer []*x509.Certificate, serverName string, now time.Time) (ServerVerificationInfo, error) {
	if p == nil {
		return ServerVerificationInfo{}, errors.New("VerifyPeer requires a non-nil PreparedTrust")
	}
	serverName = strings.TrimSpace(serverName)
	if serverName == "" {
		return ServerVerificationInfo{}, errors.New("VerifyPeer requires a non-empty serverName")
	}
	if now.IsZero() {
		now = time.Now()
	}
	return p.verifyPeer(peer, nil, serverName, true, now, nil)
}

func (p *PreparedTrust) verifyPeer(
	peerCerts []*x509.Certificate,
	verifiedChains [][]*x509.Certificate,
	serverName string,
	useCustomVerify bool,
	now time.Time,
	warn func(string),
) (ServerVerificationInfo, error) {
	info := ServerVerificationInfo{
		RootMode:                  p.mode,
		AllowConfigured:           len(p.allow) > 0,
		DenyConfigured:            len(p.deny) > 0,
		ExpiryGrace:               p.expiryGrace,
		IssuerExceptionConfigured: p.allowUnverified,
	}
	if len(peerCerts) == 0 || peerCerts[0] == nil {
		return info, errors.New("server presented no TLS certificates")
	}

	var chains [][]*x509.Certificate
	var err error
	if !useCustomVerify && len(verifiedChains) > 0 {
		chains = verifiedChains
		info.Trusted = true
	} else {
		chains, err = verifyPeerChains(peerCerts, serverName, p, now, &info, warn)
		if err != nil {
			return info, err
		}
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

func verifyPeerChains(
	peerCerts []*x509.Certificate,
	serverName string,
	trust *PreparedTrust,
	now time.Time,
	info *ServerVerificationInfo,
	warn func(string),
) ([][]*x509.Certificate, error) {
	leaf := peerCerts[0]
	verifyOpts := x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         trust.pool,
		Intermediates: newIntermediatePool(peerCerts[1:], nil),
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	chains, err := leaf.Verify(verifyOpts)
	if err == nil {
		info.Trusted = true
		return chains, nil
	}
	graceChains, triedGrace, graceErr := verifyWithExpiryGrace(leaf, serverName, trust, verifyOpts, err, now, info, warn)
	if triedGrace && graceErr == nil {
		return graceChains, nil
	}
	unverifiedCause := err
	if triedGrace && isUnknownAuthorityError(graceErr) {
		unverifiedCause = graceErr
	}
	if trust.allowUnverified && isUnknownAuthorityError(unverifiedCause) {
		return verifyWithUnverifiableIssuer(peerCerts, serverName, trust, unverifiedCause, now, info, warn)
	}
	return nil, fmt.Errorf("verify server certificate for %q: %w", serverName, err)
}

func newIntermediatePool(certs []*x509.Certificate, exclude *x509.Certificate) *x509.CertPool {
	var pool *x509.CertPool
	for _, ic := range certs {
		if ic == nil || ic == exclude {
			continue
		}
		if pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AddCert(ic)
	}
	return pool
}

func extendLeafForGrace(leaf *x509.Certificate, grace time.Duration, now time.Time) (*x509.Certificate, time.Duration, bool) {
	if grace <= 0 || leaf.IsCA || now.Before(leaf.NotBefore) {
		return nil, 0, false
	}
	age := now.Sub(leaf.NotAfter)
	if age <= 0 || age > grace {
		return nil, 0, false
	}
	// Shallow-copy the leaf with extended NotAfter while keeping VerifyOptions.CurrentTime
	// at now so intermediate and root CAs remain strictly validated at now.
	leafCopy := *leaf
	leafCopy.NotAfter = now.Add(leafGraceMargin)
	return &leafCopy, age, true
}

func expiryGraceWarning(serverName string, age time.Duration) string {
	return fmt.Sprintf("accepted expired server certificate for %s within grace window (%s expired)", serverName, age.Round(time.Second))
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
) ([][]*x509.Certificate, bool, error) {
	if !isExpiredLeafError(verifyErr, leaf, now) {
		return nil, false, nil
	}
	leafCopy, age, ok := extendLeafForGrace(leaf, trust.expiryGrace, now)
	if !ok {
		return nil, false, nil
	}
	graceChains, gErr := leafCopy.Verify(verifyOpts)
	if gErr != nil {
		return nil, true, fmt.Errorf("verify server certificate within expiry grace: %w", gErr)
	}
	restoreOriginalLeaf(graceChains, leaf)
	info.Trusted = true
	info.ExpiryExceptionUsed = true
	info.ExpiredLeafAge = age
	emitWarning(warn, expiryGraceWarning(serverName, age))
	return graceChains, true, nil
}

func verifyWithUnverifiableIssuer(
	peerCerts []*x509.Certificate,
	serverName string,
	trust *PreparedTrust,
	verifyErr error,
	now time.Time,
	info *ServerVerificationInfo,
	warn func(string),
) ([][]*x509.Certificate, error) {
	leaf := peerCerts[0]
	checkedLeaf, usedGrace, expiredAge, prepErr := prepareLeafForSuppliedVerify(leaf, trust, verifyErr, now)
	if prepErr != nil {
		return nil, prepErr
	}
	chains := verifySuppliedChains(peerCerts, checkedLeaf, serverName, now)
	if len(chains) == 0 {
		return nil, fmt.Errorf("verify server certificate for %q with supplied chain: %w", serverName, verifyErr)
	}
	restoreOriginalLeaf(chains, leaf)
	if usedGrace {
		info.ExpiryExceptionUsed = true
		info.ExpiredLeafAge = expiredAge
		emitWarning(warn, expiryGraceWarning(serverName, expiredAge))
	}
	info.IssuerExceptionUsed = true
	emitWarning(warn, fmt.Sprintf("accepted server certificate for %s with unverifiable issuer (InsecureAllowUnverifiableIssuer)", serverName))
	return chains, nil
}

func prepareLeafForSuppliedVerify(
	leaf *x509.Certificate,
	trust *PreparedTrust,
	verifyErr error,
	now time.Time,
) (*x509.Certificate, bool, time.Duration, error) {
	if now.Before(leaf.NotBefore) {
		return nil, false, 0, fmt.Errorf("verify server certificate validity: %w", verifyErr)
	}
	if !now.After(leaf.NotAfter) {
		return leaf, false, 0, nil
	}
	leafCopy, age, ok := extendLeafForGrace(leaf, trust.expiryGrace, now)
	if !ok {
		return nil, false, 0, fmt.Errorf("verify server certificate validity: %w", verifyErr)
	}
	return leafCopy, true, age, nil
}

func isSelfSigned(cert *x509.Certificate) bool {
	return cert != nil &&
		bytes.Equal(cert.RawIssuer, cert.RawSubject) &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

func isTopLevelSuppliedCA(cand *x509.Certificate, supplied []*x509.Certificate, now time.Time) bool {
	if !isSigningCA(cand) || now.Before(cand.NotBefore) || now.After(cand.NotAfter) {
		return false
	}
	if isSelfSigned(cand) {
		return true
	}
	// If another valid supplied CA signs cand, cand is an intermediate, not a top-level anchor.
	for _, other := range supplied {
		if other == nil || other == cand || !isSigningCA(other) {
			continue
		}
		if bytes.Equal(cand.RawIssuer, other.RawSubject) && cand.CheckSignatureFrom(other) == nil {
			return false
		}
	}
	return true
}

func verifySuppliedChains(
	peerCerts []*x509.Certificate,
	checkedLeaf *x509.Certificate,
	serverName string,
	now time.Time,
) [][]*x509.Certificate {
	leaf := peerCerts[0]
	var all [][]*x509.Certificate
	if isSelfSigned(leaf) {
		rootPool := x509.NewCertPool()
		rootPool.AddCert(checkedLeaf)
		if chains, err := checkedLeaf.Verify(x509.VerifyOptions{
			DNSName:     serverName,
			Roots:       rootPool,
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err == nil {
			all = append(all, chains...)
		}
	}
	supplied := peerCerts[1:]
	for _, cand := range supplied {
		if !isTopLevelSuppliedCA(cand, supplied, now) {
			continue
		}
		rootPool := x509.NewCertPool()
		rootPool.AddCert(cand)
		if chains, err := checkedLeaf.Verify(x509.VerifyOptions{
			DNSName:       serverName,
			Roots:         rootPool,
			Intermediates: newIntermediatePool(supplied, cand),
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err == nil {
			all = append(all, chains...)
		}
	}
	return all
}

func restoreOriginalLeaf(chains [][]*x509.Certificate, leaf *x509.Certificate) {
	for _, chain := range chains {
		if len(chain) > 0 {
			chain[0] = leaf
		}
	}
}

func isExpiredLeafError(err error, leaf *x509.Certificate, now time.Time) bool {
	certErr, ok := errors.AsType[x509.CertificateInvalidError](err)
	return ok && certErr.Reason == x509.Expired && now.After(leaf.NotAfter)
}

func isUnknownAuthorityError(err error) bool {
	_, ok := errors.AsType[x509.UnknownAuthorityError](err)
	return ok
}

func enforceCAPolicy(
	chains [][]*x509.Certificate,
	trust *PreparedTrust,
	now time.Time,
) (*x509.Certificate, error) {
	var firstAnchor *x509.Certificate
	for _, chain := range chains {
		if len(chain) == 0 {
			continue
		}
		anchor := chain[len(chain)-1]
		if firstAnchor == nil {
			firstAnchor = anchor
		}
		if !chainCAsValidAndPermitted(chain, trust.deny, now) {
			continue
		}
		if len(trust.allow) == 0 || matchesAnySelector(anchor, trust.allow) {
			return anchor, nil
		}
	}
	if len(trust.deny) > 0 {
		return firstAnchor, fmt.Errorf("%w: matched denied CA or invalid CA in chain", ErrCAPolicyRejected)
	}
	if len(trust.allow) > 0 {
		return firstAnchor, fmt.Errorf("%w: anchor did not match any allowed CA selector", ErrCAPolicyRejected)
	}
	return firstAnchor, fmt.Errorf("%w: no valid CA chain available", ErrCAPolicyRejected)
}

func chainCAsValidAndPermitted(chain []*x509.Certificate, deny []CASelector, now time.Time) bool {
	if len(chain) == 0 {
		return false
	}
	if len(chain) == 1 {
		return chain[0] != nil && !matchesAnySelector(chain[0], deny)
	}
	for _, ca := range chain[1:] {
		if ca == nil || now.Before(ca.NotBefore) || now.After(ca.NotAfter) {
			return false
		}
		if matchesAnySelector(ca, deny) {
			return false
		}
	}
	return true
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
