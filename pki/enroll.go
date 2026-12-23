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
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/otuschhoff/adbind/ad/hostinfo"
)

const (
	// DefaultECDSABits is the recommended minimum ECDSA curve size (P-384).
	DefaultECDSABits = 384
	// DefaultRSABits is the recommended minimum RSA key size (4096 bits).
	DefaultRSABits = 4096

	// KeyTypeAuto selects ECDSA P-384 with automatic fallback to RSA-4096.
	KeyTypeAuto = "auto"
	// KeyTypeECDSA selects an ECDSA key pair.
	KeyTypeECDSA = "ecdsa"
	// KeyTypeRSA selects an RSA key pair.
	KeyTypeRSA = "rsa"

	ecdsaBits256    = 256
	ecdsaBits521    = 521
	minRSABits      = 2048
	maxRSABits      = 8192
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
	if out.CN != "" && !strings.ContainsAny(out.CN, " \t@") && net.ParseIP(out.CN) == nil {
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
	switch strings.ToLower(strings.TrimSpace(spec.KeyType)) {
	case "", KeyTypeAuto, KeyTypeECDSA, "ec":
		bits := cmp.Or(spec.KeyBits, DefaultECDSABits)
		if bits != ecdsaBits256 && bits != DefaultECDSABits && bits != ecdsaBits521 {
			return "", 0, fmt.Errorf("invalid ECDSA curve bits %d (want %d, %d, or %d)", bits, ecdsaBits256, DefaultECDSABits, ecdsaBits521)
		}
		if err := checkMinimumKeyStrength("ECDSA P-", bits, DefaultECDSABits, spec.Force, warnW); err != nil {
			return "", 0, err
		}
		return KeyTypeECDSA, bits, nil
	case KeyTypeRSA:
		bits := cmp.Or(spec.KeyBits, DefaultRSABits)
		if bits < minRSABits || bits > maxRSABits {
			return "", 0, fmt.Errorf("invalid RSA key size %d (want %d..%d)", bits, minRSABits, maxRSABits)
		}
		if err := checkMinimumKeyStrength("RSA-", bits, DefaultRSABits, spec.Force, warnW); err != nil {
			return "", 0, err
		}
		return KeyTypeRSA, bits, nil
	default:
		return "", 0, fmt.Errorf("unsupported key type %q (want auto, ecdsa, or rsa)", spec.KeyType)
	}
}

func checkMinimumKeyStrength(label string, bits, minRecommended int, force bool, warnW io.Writer) error {
	if bits >= minRecommended {
		return nil
	}
	if warnW != nil {
		_, _ = fmt.Fprintf(warnW, "WARNING: %s%d is weaker than the recommended minimum (%s%d)\n", label, bits, label, minRecommended)
	}
	if !force {
		return fmt.Errorf("%w: %s%d rejected (minimum recommended is %s%d); pass --force to confirm", ErrWeakKey, label, bits, label, minRecommended)
	}
	return nil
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
	if keyType == KeyTypeRSA {
		if bits < minRSABits || bits > maxRSABits {
			return nil, fmt.Errorf("RSA key size %d out of supported range [%d, %d]", bits, minRSABits, maxRSABits)
		}
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return nil, fmt.Errorf("generate RSA key: %w", err)
		}
		return k, nil
	}
	var curve elliptic.Curve
	switch bits {
	case ecdsaBits256:
		curve = elliptic.P256()
	case DefaultECDSABits:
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

// EnrollWithFallback generates a key+CSR and calls submit. When spec.KeyType is
// "" or "auto" and the CA rejects ECDSA P-384, it automatically falls back to RSA-4096.
func EnrollWithFallback(
	spec CSRSpec,
	warnW io.Writer,
	submit func(csrDER []byte) (EnrollResult, error),
) ([]byte, EnrollResult, error) {
	if submit == nil {
		return nil, EnrollResult{}, errors.New("enrollment submit callback is required")
	}
	var keyPEM []byte
	keepKey := false
	// Wipe any generated private key bytes whenever EnrollWithFallback exits
	// via error or panic without returning ownership of keyPEM to the caller.
	defer func() {
		if !keepKey && len(keyPEM) > 0 {
			clear(keyPEM)
		}
	}()

	var csrDER []byte
	var err error
	keyPEM, csrDER, err = GenerateKeyAndCSR(spec, warnW)
	if err != nil {
		return nil, EnrollResult{}, err
	}

	out, err := submit(csrDER)
	accepted := err == nil && (out.Disposition == CRDispIssued || out.Disposition == CRDispUnderSubmission)
	kt := strings.ToLower(strings.TrimSpace(spec.KeyType))
	if accepted || (kt != "" && kt != KeyTypeAuto) {
		if err != nil {
			return nil, out, err
		}
		keepKey = true
		return keyPEM, out, nil
	}

	// Wipe the discarded ECDSA private key before generating the RSA fallback.
	clear(keyPEM)
	keyPEM = nil
	logECDSAFallback(warnW, out, err)

	rsaSpec := spec
	rsaSpec.KeyType = KeyTypeRSA
	rsaSpec.KeyBits = DefaultRSABits
	keyPEM, csrDER, err = GenerateKeyAndCSR(rsaSpec, warnW)
	if err != nil {
		return nil, EnrollResult{}, err
	}
	out, err = submit(csrDER)
	if err != nil {
		return nil, out, err
	}
	keepKey = true
	return keyPEM, out, nil
}

func logECDSAFallback(warnW io.Writer, out EnrollResult, err error) {
	if warnW == nil {
		return
	}
	reason := fmt.Sprintf("disposition=%s (%s)", DispositionName(out.Disposition), out.DispositionMessage)
	if err != nil {
		reason = err.Error()
	}
	_, _ = fmt.Fprintf(warnW, "INFO: ECDSA P-%d was not accepted by CA (%s); falling back to RSA-%d\n", DefaultECDSABits, reason, DefaultRSABits)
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
	parts := make([]string, 0, len(attrs)+1)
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

// WritePrivateKeyFile writes keyPEM atomically to outPath with mode 0600,
// refusing to follow an existing symlink and enforcing 0600 even when replacing
// a pre-existing file with broader permissions.
func WritePrivateKeyFile(outPath string, keyPEM []byte) error {
	return writeFileAtomic(outPath, keyPEM, "private key")
}

// WriteCertOutput atomically writes der to outPath (mode 0600, refusing symlinks),
// PEM-encoding it when it parses as an X.509 certificate.
func WriteCertOutput(outPath string, der []byte) error {
	if outPath == "" || len(der) == 0 {
		return nil
	}
	payload := der
	if _, err := x509.ParseCertificate(der); err == nil {
		payload = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return writeFileAtomic(outPath, payload, "certificate output")
}

// WriteCRLOutput atomically writes a DER-encoded CRL to outPath as PEM (mode 0600, refusing symlinks).
func WriteCRLOutput(outPath string, der []byte) error {
	if outPath == "" || len(der) == 0 {
		return nil
	}
	payload := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
	return writeFileAtomic(outPath, payload, "CRL output")
}

func writeFileAtomic(outPath string, payload []byte, kind string) error {
	if outPath == "" || len(payload) == 0 {
		return nil
	}
	if info, err := os.Lstat(outPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write %s through symlink %q", kind, outPath)
	}

	dir := filepath.Dir(outPath)
	tmp, err := os.CreateTemp(dir, ".adbind-pki-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp %s file in %q: %w", kind, dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp %s file: %w", kind, err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp %s file: %w", kind, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp %s file: %w", kind, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp %s file: %w", kind, err)
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return fmt.Errorf("rename %s %q: %w", kind, outPath, err)
	}
	cleanup = false
	return nil
}
