package pki

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/otuschhoff/adbind/ad/hostinfo"
)

const (
	// DefaultECDSABits is the recommended minimum ECDSA curve size (P-384).
	DefaultECDSABits = 384
	// DefaultRSABits is the recommended minimum RSA key size (4096 bits).
	DefaultRSABits = 4096

	maxCSRFileBytes = 256 * 1024
)

// CSRSpec describes the subject, SANs, and private key parameters for key/CSR generation.
type CSRSpec struct {
	CN       string
	DNSNames []string
	Aliases  []string
	IPs      []string
	Emails   []string
	KeyType  string
	KeyBits  int
	Force    bool
}

// EnrollResult holds the outcome of a certificate enrollment or retrieval call.
type EnrollResult struct {
	RequestID          uint32
	Disposition        uint32
	DispositionMessage string
	EncodedCert        []byte
}

// CanonicalLocalHost returns the local host's canonical FQDN using cross-platform
// hostinfo discovery, falling back to os.Hostname() qualified with fallbackDomain.
func CanonicalLocalHost(ctx context.Context, fallbackDomain string) string {
	if info, err := hostinfo.DiscoverHost(ctx, fallbackDomain); err == nil && info.FQDN != "" {
		return info.FQDN
	}
	hostname, err := os.Hostname()
	if err != nil {
		return ""
	}
	hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if hostname == "" || strings.Contains(hostname, ".") || fallbackDomain == "" {
		return hostname
	}
	return hostname + "." + fallbackDomain
}

func qualifyHostName(name, defaultDomain string) string {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return ""
	}
	if strings.Contains(name, ".") || strings.ContainsAny(name, " \t@") || net.ParseIP(name) != nil {
		return name
	}
	if defaultDomain != "" {
		return name + "." + defaultDomain
	}
	return name
}

func isDNSLikeName(name string) bool {
	return name != "" && !strings.ContainsAny(name, " \t@") && net.ParseIP(name) == nil
}

func appendUniqueDNS(list []string, seen map[string]struct{}, name string) []string {
	if name == "" {
		return list
	}
	key := strings.ToLower(name)
	if _, exists := seen[key]; exists {
		return list
	}
	seen[key] = struct{}{}
	return append(list, name)
}

// NormalizeCSRSpec qualifies shortnames, defaults CN/DNS SANs from canonicalHost,
// ensures DNS-like CNs are present in DNSNames, and merges deduplicated Aliases.
func NormalizeCSRSpec(spec CSRSpec, canonicalHost, adDomain string) CSRSpec {
	defaultDomain := cmp.Or(
		hostinfo.HostDomain(canonicalHost),
		strings.ToLower(strings.TrimSuffix(strings.TrimSpace(adDomain), ".")),
	)

	out := spec
	out.CN = qualifyHostName(spec.CN, defaultDomain)

	capHint := len(spec.DNSNames) + len(spec.Aliases) + 1
	seen := make(map[string]struct{}, capHint)
	dnsNames := make([]string, 0, capHint)

	if out.CN == "" && len(spec.DNSNames) == 0 {
		out.CN = qualifyHostName(canonicalHost, defaultDomain)
	}
	if isDNSLikeName(out.CN) {
		dnsNames = appendUniqueDNS(dnsNames, seen, out.CN)
	}
	for _, d := range spec.DNSNames {
		dnsNames = appendUniqueDNS(dnsNames, seen, qualifyHostName(d, defaultDomain))
	}
	if out.CN == "" && len(dnsNames) > 0 {
		out.CN = dnsNames[0]
	}
	for _, a := range spec.Aliases {
		dnsNames = appendUniqueDNS(dnsNames, seen, qualifyHostName(a, defaultDomain))
	}

	out.DNSNames = dnsNames
	out.Aliases = nil
	return out
}

// ValidateKeySpec validates and normalizes KeyType/KeyBits, rejecting weaker
// than recommended key sizes unless Force is true.
func ValidateKeySpec(spec CSRSpec, warnW io.Writer) (string, int, error) {
	kt := strings.ToLower(strings.TrimSpace(spec.KeyType))
	switch kt {
	case "", "auto", "ecdsa", "ec":
		return validateECDSASpec(spec.KeyBits, spec.Force, warnW)
	case "rsa":
		return validateRSASpec(spec.KeyBits, spec.Force, warnW)
	default:
		return "", 0, fmt.Errorf("unsupported key type %q (want auto, ecdsa, or rsa)", spec.KeyType)
	}
}

func validateECDSASpec(bits int, force bool, warnW io.Writer) (string, int, error) {
	if bits == 0 {
		bits = DefaultECDSABits
	}
	switch bits {
	case 256, 384, 521:
	default:
		return "", 0, fmt.Errorf("invalid ECDSA curve bits %d (want 256, 384, or 521)", bits)
	}
	if bits < DefaultECDSABits {
		if warnW != nil {
			_, _ = fmt.Fprintf(warnW, "WARNING: ECDSA P-%d is weaker than the recommended minimum (ECDSA P-%d)\n", bits, DefaultECDSABits)
		}
		if !force {
			return "", 0, fmt.Errorf("%w: ECDSA P-%d rejected (minimum recommended is ECDSA P-%d); pass --force to confirm", ErrWeakKey, bits, DefaultECDSABits)
		}
	}
	return "ecdsa", bits, nil
}

func validateRSASpec(bits int, force bool, warnW io.Writer) (string, int, error) {
	if bits == 0 {
		bits = DefaultRSABits
	}
	if bits < 2048 || bits > 8192 {
		return "", 0, fmt.Errorf("invalid RSA key size %d (want 2048..8192)", bits)
	}
	if bits < DefaultRSABits {
		if warnW != nil {
			_, _ = fmt.Fprintf(warnW, "WARNING: RSA-%d is weaker than the recommended minimum (RSA-%d)\n", bits, DefaultRSABits)
		}
		if !force {
			return "", 0, fmt.Errorf("%w: RSA-%d rejected (minimum recommended is RSA-%d); pass --force to confirm", ErrWeakKey, bits, DefaultRSABits)
		}
	}
	return "rsa", bits, nil
}

// GenerateKeyAndCSR generates a fresh private key (PKCS#8 PEM) and PKCS#10 CSR (DER).
func GenerateKeyAndCSR(spec CSRSpec, warnW io.Writer) ([]byte, []byte, error) {
	kt, bits, err := ValidateKeySpec(spec, warnW)
	if err != nil {
		return nil, nil, err
	}

	signer, err := generateSigner(kt, bits)
	if err != nil {
		return nil, nil, err
	}

	ipAddrs := make([]net.IP, 0, len(spec.IPs))
	for _, raw := range spec.IPs {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			return nil, nil, fmt.Errorf("invalid IP SAN %q", raw)
		}
		ipAddrs = append(ipAddrs, ip)
	}

	tmpl := &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: spec.CN},
		DNSNames:       spec.DNSNames,
		IPAddresses:    ipAddrs,
		EmailAddresses: spec.Emails,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, signer)
	if err != nil {
		return nil, nil, fmt.Errorf("create PKCS#10 CSR: %w", err)
	}

	pkcs8, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal PKCS#8 private key: %w", err)
	}
	defer clear(pkcs8)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return keyPEM, csrDER, nil
}

func generateSigner(keyType string, bits int) (crypto.Signer, error) {
	if keyType == "rsa" {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return nil, fmt.Errorf("generate RSA key: %w", err)
		}
		return k, nil
	}
	var curve elliptic.Curve
	switch bits {
	case 256:
		curve = elliptic.P256()
	case 384:
		curve = elliptic.P384()
	default:
		curve = elliptic.P521()
	}
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ECDSA key: %w", err)
	}
	return k, nil
}

func isAutoKeyType(keyType string) bool {
	kt := strings.ToLower(strings.TrimSpace(keyType))
	return kt == "" || kt == "auto"
}

// EnrollWithFallback generates a key+CSR and calls submit. When spec.KeyType is
// "" or "auto" and the CA rejects ECDSA P-384, it automatically falls back to RSA-4096.
func EnrollWithFallback(
	spec CSRSpec,
	warnW io.Writer,
	submit func(csrDER []byte) (EnrollResult, error),
) ([]byte, EnrollResult, error) {
	keyPEM, csrDER, err := GenerateKeyAndCSR(spec, warnW)
	if err != nil {
		return nil, EnrollResult{}, err
	}

	out, err := submit(csrDER)
	accepted := err == nil && (out.Disposition == CRDispIssued || out.Disposition == CRDispUnderSubmission)
	if accepted || !isAutoKeyType(spec.KeyType) {
		return keyPEM, out, err
	}

	reason := ""
	if err != nil {
		reason = err.Error()
	} else {
		reason = fmt.Sprintf("disposition=%s (%s)", DispositionName(out.Disposition), out.DispositionMessage)
	}
	if warnW != nil {
		_, _ = fmt.Fprintf(warnW, "INFO: ECDSA P-%d was not accepted by CA (%s); falling back to RSA-%d\n", DefaultECDSABits, reason, DefaultRSABits)
	}

	rsaSpec := spec
	rsaSpec.KeyType = "rsa"
	rsaSpec.KeyBits = DefaultRSABits
	keyPEM, csrDER, err = GenerateKeyAndCSR(rsaSpec, warnW)
	if err != nil {
		return nil, EnrollResult{}, err
	}
	out, err = submit(csrDER)
	return keyPEM, out, err
}

// LoadCSRBytes reads a PEM- or DER-encoded PKCS#10 CSR file (bounded to 256 KiB)
// and returns raw DER bytes.
func LoadCSRBytes(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path) //nolint:gosec // Caller-supplied CSR input file path.
	if err != nil {
		return nil, fmt.Errorf("open CSR %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxCSRFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read CSR %q: %w", path, err)
	}
	if len(data) > maxCSRFileBytes {
		return nil, fmt.Errorf("CSR file %q exceeds maximum size of %d bytes", path, maxCSRFileBytes)
	}
	if block, _ := pem.Decode(data); block != nil {
		return block.Bytes, nil
	}
	return data, nil
}

// BuildAttributesString formats a newline-delimited MS-WCCE/MS-ICPR request
// attribute string from an optional template name and extra Name:Value pairs.
func BuildAttributesString(template string, attrs []string) string {
	var parts []string
	if template != "" {
		parts = append(parts, "CertificateTemplate:"+template)
	}
	for _, a := range attrs {
		if strings.TrimSpace(a) != "" {
			parts = append(parts, a)
		}
	}
	return strings.Join(parts, "\n")
}

// WriteCertOutput writes der to outPath, PEM-encoding it when it parses as an X.509 certificate.
func WriteCertOutput(outPath string, der []byte) error {
	if outPath == "" || len(der) == 0 {
		return nil
	}
	var payload []byte
	if _, err := x509.ParseCertificate(der); err == nil {
		payload = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	} else {
		payload = der
	}
	if err := os.WriteFile(outPath, payload, 0o600); err != nil {
		return fmt.Errorf("write output %q: %w", outPath, err)
	}
	return nil
}
