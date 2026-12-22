// Package adtls provides hardened X.509 client-certificate loading, strict CA
// bundle parsing, server trust-policy verification, and handshake evidence
// recording for LDAPS mTLS, Kerberos PKINIT, and downstream Active Directory
// CLI applications.
package adtls

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/ad/internal/fileguard"
)

const (
	maxCertFileBytes     = 1 << 20
	maxKeyFileBytes      = 256 << 10
	maxCABundleBytes     = 4 << 20
	maxCABundleCerts     = 512
	sanTagOtherName      = 0
	otherNameExplicitTag = 0
	pemTypeCertificate   = "CERTIFICATE"
	pemBeginCertificate  = "-----BEGIN CERTIFICATE-----"
	pemEndCertificate    = "-----END CERTIFICATE-----"
	pemBeginMarker       = "-----BEGIN"
	pemEndMarker         = "-----END"
)

func oidSubjectAltName() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{2, 5, 29, 17} }

func oidPKINITClientAuth() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 4}
}

func oidMSSmartcardLogon() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}
}

func oidMSUserPrincipal() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
}

func oidPKINITSAN() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 2} }

// ErrClientCertificateInvalid indicates a client certificate failed structural,
// signer-binding, validity-window, KeyUsage, or EKU validation.
var ErrClientCertificateInvalid = errors.New("invalid client certificate")

// ClientCertUsage selects the Extended Key Usage (EKU) policy enforced by
// [ValidateClientCertificate].
type ClientCertUsage string

const (
	// ClientCertTLS validates a certificate for TLS client authentication
	// (ExtKeyUsageClientAuth or ExtKeyUsageAny).
	ClientCertTLS ClientCertUsage = "tls"
	// ClientCertPKINIT validates a certificate for Kerberos PKINIT
	// (id-pkinit-KPClientAuth 1.3.6.1.5.2.3.4 or MS Smartcard Logon
	// 1.3.6.1.4.1.311.20.2.2).
	ClientCertPKINIT ClientCertUsage = "pkinit"
)

// CertificateInfo is a detached, nonsecret summary of an X.509 certificate.
type CertificateInfo struct {
	Subject              string    `json:"subject"`
	Issuer               string    `json:"issuer"`
	SHA256               string    `json:"sha256"`
	NotBefore            time.Time `json:"not_before"`
	NotAfter             time.Time `json:"not_after"`
	PublicKeyAlgorithm   string    `json:"public_key_algorithm"`
	SignatureAlgorithm   string    `json:"signature_algorithm"`
	PublicKey            string    `json:"public_key"`
	ClassicalKeyStrength int       `json:"classical_key_strength_bits"`
}

// DescribeCertificate builds a detached [CertificateInfo] snapshot for cert
// with ClassicalKeyStrength computed per NIST SP 800-57 Part 1 Rev. 5 Table 2.
func DescribeCertificate(cert *x509.Certificate) *CertificateInfo {
	if cert == nil {
		return nil
	}
	sum := sha256.Sum256(cert.Raw)
	pubDesc, bits := PublicKeyStrength(cert.PublicKey)
	return &CertificateInfo{
		Subject:              cert.Subject.String(),
		Issuer:               cert.Issuer.String(),
		SHA256:               hex.EncodeToString(sum[:]),
		NotBefore:            cert.NotBefore.UTC(),
		NotAfter:             cert.NotAfter.UTC(),
		PublicKeyAlgorithm:   cert.PublicKeyAlgorithm.String(),
		SignatureAlgorithm:   cert.SignatureAlgorithm.String(),
		PublicKey:            pubDesc,
		ClassicalKeyStrength: bits,
	}
}

// LoadClientCertificate loads an X.509 client certificate chain and owner-private
// key from disk using bounded, hardened reads ([fileguard.ReadRegularFile] for
// the certificate chain and [fileguard.ReadPrivateFile] for the private key),
// zeroes raw key bytes with clear, verifies signer/leaf key correspondence,
// and returns a defensively cloned [*tls.Certificate].
func LoadClientCertificate(certPath, keyPath string) (*tls.Certificate, error) {
	if strings.TrimSpace(certPath) == "" || strings.TrimSpace(keyPath) == "" {
		return nil, errors.New("client certificate and private key paths are required")
	}
	certPEM, err := fileguard.ReadRegularFile(certPath, maxCertFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read client certificate: %w", err)
	}
	if _, parseErr := ParseCABundlePEM(certPEM); parseErr != nil {
		return nil, fmt.Errorf("validate client certificate PEM: %w", parseErr)
	}
	keyPEM, err := fileguard.ReadPrivateFile(keyPath, maxKeyFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read client private key: %w", err)
	}
	defer clear(keyPEM)

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse client certificate keypair: %w", err)
	}
	return CloneClientCertificate(&pair)
}

// CloneClientCertificate returns a defensively deep-copied [*tls.Certificate]
// after validating that the certificate chain is non-empty, the leaf parses
// cleanly, PrivateKey is a non-nil (and non-typed-nil) [crypto.Signer], and
// the signer's public key matches the leaf certificate's public key.
func CloneClientCertificate(cert *tls.Certificate) (*tls.Certificate, error) {
	if cert == nil {
		return nil, errors.New("client certificate is nil")
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("client certificate chain is empty")
	}
	signer, err := extractValidSigner(cert.PrivateKey)
	if err != nil {
		return nil, err
	}
	chain := make([][]byte, len(cert.Certificate))
	var leaf *x509.Certificate
	for i, der := range cert.Certificate {
		if len(der) == 0 {
			return nil, fmt.Errorf("%w: certificate chain entry %d is empty", ErrClientCertificateInvalid, i)
		}
		copied := slices.Clone(der)
		parsed, parseErr := x509.ParseCertificate(copied)
		if parseErr != nil {
			return nil, fmt.Errorf("%w: parse certificate chain entry %d: %w", ErrClientCertificateInvalid, i, parseErr)
		}
		chain[i] = copied
		if i == 0 {
			leaf = parsed
		}
	}
	if leaf == nil {
		return nil, fmt.Errorf("%w: certificate chain is empty", ErrClientCertificateInvalid)
	}
	if err := verifySignerMatchesLeaf(signer, leaf); err != nil {
		return nil, err
	}
	scts := make([][]byte, len(cert.SignedCertificateTimestamps))
	for i, sct := range cert.SignedCertificateTimestamps {
		scts[i] = slices.Clone(sct)
	}
	if len(scts) == 0 {
		scts = nil
	}
	return &tls.Certificate{
		Certificate:                  chain,
		PrivateKey:                   signer,
		SupportedSignatureAlgorithms: slices.Clone(cert.SupportedSignatureAlgorithms),
		OCSPStaple:                   slices.Clone(cert.OCSPStaple),
		SignedCertificateTimestamps:  scts,
		Leaf:                         leaf,
	}, nil
}

func extractValidSigner(key crypto.PrivateKey) (crypto.Signer, error) {
	if isNilInterface(key) {
		return nil, fmt.Errorf("%w: private key is nil", ErrClientCertificateInvalid)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%w: private key does not implement crypto.Signer", ErrClientCertificateInvalid)
	}
	if isNilInterface(signer.Public()) {
		return nil, fmt.Errorf("%w: signer returned nil public key", ErrClientCertificateInvalid)
	}
	return signer, nil
}

func verifySignerMatchesLeaf(signer crypto.Signer, leaf *x509.Certificate) error {
	pub := signer.Public()
	eq, ok := pub.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !eq.Equal(leaf.PublicKey) {
		return fmt.Errorf("%w: private key does not match leaf public key", ErrClientCertificateInvalid)
	}
	return nil
}

func isNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	k := rv.Kind()
	if k == reflect.Pointer || k == reflect.Interface || k == reflect.Slice ||
		k == reflect.Map || k == reflect.Func || k == reflect.Chan {
		return rv.IsNil()
	}
	return false
}

// ValidateClientCertificate validates cert's leaf/signer binding, validity
// window at now (defaulting to time.Now() when zero), KeyUsageDigitalSignature,
// and Extended Key Usage according to usage without deep-cloning the chain.
func ValidateClientCertificate(cert *tls.Certificate, usage ClientCertUsage, now time.Time) error {
	if cert == nil || len(cert.Certificate) == 0 || len(cert.Certificate[0]) == 0 {
		return fmt.Errorf("%w: certificate chain is empty", ErrClientCertificateInvalid)
	}
	signer, err := extractValidSigner(cert.PrivateKey)
	if err != nil {
		return err
	}
	leaf := cert.Leaf
	if leaf == nil {
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return fmt.Errorf("%w: parse leaf certificate: %w", ErrClientCertificateInvalid, err)
		}
	}
	if err := verifySignerMatchesLeaf(signer, leaf); err != nil {
		return err
	}
	return validateLeafConstraints(leaf, usage, now)
}

func validateLeafConstraints(leaf *x509.Certificate, usage ClientCertUsage, now time.Time) error {
	if now.IsZero() {
		now = time.Now()
	}
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("%w: not valid before %s", ErrClientCertificateInvalid, leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("%w: expired at %s", ErrClientCertificateInvalid, leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return fmt.Errorf("%w: lacks KeyUsageDigitalSignature", ErrClientCertificateInvalid)
	}
	switch usage {
	case ClientCertTLS:
		return validateClientTLSEKU(leaf)
	case ClientCertPKINIT:
		return validateClientPKINITEKU(leaf)
	default:
		return fmt.Errorf("%w: unsupported usage %q", ErrClientCertificateInvalid, usage)
	}
}

func validateClientTLSEKU(leaf *x509.Certificate) error {
	if len(leaf.ExtKeyUsage) == 0 && len(leaf.UnknownExtKeyUsage) == 0 {
		return nil
	}
	for _, eku := range leaf.ExtKeyUsage {
		if eku == x509.ExtKeyUsageClientAuth || eku == x509.ExtKeyUsageAny {
			return nil
		}
	}
	return fmt.Errorf("%w: lacks ExtKeyUsageClientAuth", ErrClientCertificateInvalid)
}

func validateClientPKINITEKU(leaf *x509.Certificate) error {
	hasClientAuth := slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
		slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny)
	hasPKINIT := false
	smartcardOID := oidMSSmartcardLogon()
	pkinitOID := oidPKINITClientAuth()
	for _, oid := range leaf.UnknownExtKeyUsage {
		switch {
		case oid.Equal(smartcardOID):
			return nil
		case oid.Equal(pkinitOID):
			hasPKINIT = true
		}
	}
	if hasPKINIT && hasClientAuth {
		return nil
	}
	return fmt.Errorf("%w: lacks Smartcard Logon (1.3.6.1.4.1.311.20.2.2) or PKINIT (1.3.6.1.5.2.3.4) + ClientAuth EKU", ErrClientCertificateInvalid)
}

// ClientCertificateGetter returns a [*tls.Config.GetClientCertificate] callback
// that validates cert's leaf constraints against now (defaulting to time.Now)
// and verifies server compatibility via [tls.CertificateRequestInfo.SupportsCertificate].
// cert must already have been validated and cloned via [CloneClientCertificate].
func ClientCertificateGetter(cert *tls.Certificate, now func() time.Time) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	if now == nil {
		now = time.Now
	}
	return func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if cert == nil || cert.Leaf == nil {
			return nil, fmt.Errorf("%w: certificate is nil", ErrClientCertificateInvalid)
		}
		if err := validateLeafConstraints(cert.Leaf, ClientCertTLS, now()); err != nil {
			return nil, fmt.Errorf("client certificate invalid at handshake: %w", err)
		}
		if req != nil {
			if err := req.SupportsCertificate(cert); err != nil {
				return nil, fmt.Errorf("server does not accept client certificate: %w", err)
			}
		}
		return cert, nil
	}
}

// LoadCABundle reads path via [fileguard.ReadRegularFile] (bounded to 4 MiB)
// and parses it strictly via [ParseCABundlePEM].
func LoadCABundle(path string) ([][]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("CA bundle path is required")
	}
	body, err := fileguard.ReadRegularFile(path, maxCABundleBytes)
	if err != nil {
		return nil, fmt.Errorf("read CA bundle: %w", err)
	}
	return ParseCABundlePEM(body)
}

type pemCertMarkers struct {
	beginCert []byte
	endCert   []byte
	beginAny  []byte
	endAny    []byte
}

// ParseCABundlePEM strictly decodes PEM-encoded X.509 certificates using
// per-block framing. It rejects empty bundles, non-CERTIFICATE PEM blocks,
// PEM headers, non-whitespace data before/between/after blocks, nested or
// mismatched BEGIN/END markers, malformed DER certificates, and bundles
// exceeding 512 certificates.
func ParseCABundlePEM(body []byte) ([][]byte, error) {
	markers := pemCertMarkers{
		beginCert: []byte(pemBeginCertificate),
		endCert:   []byte(pemEndCertificate),
		beginAny:  []byte(pemBeginMarker),
		endAny:    []byte(pemEndMarker),
	}
	rest := body
	var certs [][]byte
	for {
		rest = bytes.TrimSpace(rest)
		if len(rest) == 0 {
			break
		}
		if len(certs) >= maxCABundleCerts {
			return nil, fmt.Errorf("certificate bundle exceeds %d certificates", maxCABundleCerts)
		}
		framed, remaining, frameErr := nextFramedCertPEM(rest, markers)
		if frameErr != nil {
			return nil, frameErr
		}
		der, decodeErr := decodeFramedCertPEM(framed, len(certs)+1)
		if decodeErr != nil {
			return nil, decodeErr
		}
		certs = append(certs, der)
		rest = remaining
	}
	if len(certs) == 0 {
		return nil, errors.New("certificate bundle contains no certificates")
	}
	return certs, nil
}

func decodeFramedCertPEM(framed []byte, index int) ([]byte, error) {
	block, trailing := pem.Decode(framed)
	if block == nil || len(bytes.TrimSpace(trailing)) != 0 {
		return nil, errors.New("malformed or truncated PEM certificate block")
	}
	if block.Type != pemTypeCertificate {
		return nil, fmt.Errorf("unexpected PEM block type %q (only %s allowed)", block.Type, pemTypeCertificate)
	}
	if len(block.Headers) != 0 {
		return nil, errors.New("unexpected PEM headers in certificate block")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return nil, fmt.Errorf("parse X.509 certificate %d: %w", index, err)
	}
	return block.Bytes, nil
}

func nextFramedCertPEM(rest []byte, markers pemCertMarkers) ([]byte, []byte, error) {
	if !bytes.HasPrefix(rest, markers.beginCert) {
		return nil, nil, errors.New("unexpected or malformed PEM data (expected BEGIN CERTIFICATE)")
	}
	beginTail := rest[len(markers.beginCert):]
	beginNL := bytes.IndexByte(beginTail, '\n')
	if beginNL < 0 || !isLineEndingSpace(beginTail[:beginNL]) {
		return nil, nil, errors.New("malformed BEGIN CERTIFICATE header line")
	}
	bodyStart := len(markers.beginCert) + beginNL + 1
	endOffset := bytes.Index(rest[bodyStart:], markers.endCert)
	if endOffset < 0 {
		return nil, nil, errors.New("truncated PEM certificate block (missing END CERTIFICATE)")
	}
	body := rest[bodyStart : bodyStart+endOffset]
	if endOffset > 0 && body[endOffset-1] != '\n' {
		return nil, nil, errors.New("malformed END CERTIFICATE footer line")
	}
	if bytes.Contains(body, markers.beginAny) || bytes.Contains(body, markers.endAny) {
		return nil, nil, errors.New("nested or mismatched PEM marker inside certificate block")
	}
	afterEnd := bodyStart + endOffset + len(markers.endCert)
	endTail := rest[afterEnd:]
	endNL := bytes.IndexByte(endTail, '\n')
	if endNL < 0 {
		if !isLineEndingSpace(endTail) {
			return nil, nil, errors.New("unexpected trailing characters after END CERTIFICATE")
		}
		return rest, nil, nil
	}
	if !isLineEndingSpace(endTail[:endNL]) {
		return nil, nil, errors.New("unexpected trailing characters after END CERTIFICATE")
	}
	blockEnd := afterEnd + endNL + 1
	return rest[:blockEnd], rest[blockEnd:], nil
}

func isLineEndingSpace(b []byte) bool {
	if len(b) > 0 && b[len(b)-1] == '\r' {
		b = b[:len(b)-1]
	}
	for _, ch := range b {
		if ch != ' ' && ch != '\t' {
			return false
		}
	}
	return true
}

// ExtractCertificatePrincipals extracts Active Directory UPN
// (1.3.6.1.4.1.311.20.2.3) and RFC 4556 PKINIT SAN (1.3.6.1.5.2.2) principal
// names from cert's Subject Alternative Name extension, deduplicated in order.
func ExtractCertificatePrincipals(cert *x509.Certificate) ([]string, error) {
	if cert == nil {
		return nil, errors.New("certificate is nil")
	}
	sanOID := oidSubjectAltName()
	var out []string
	var seen map[string]struct{}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(sanOID) {
			continue
		}
		names, err := parseSANOtherNames(ext.Value)
		if err != nil {
			return nil, err
		}
		if len(names) == 0 {
			continue
		}
		if seen == nil {
			seen = make(map[string]struct{}, len(names))
		}
		for _, n := range names {
			key := strings.ToLower(n)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, n)
		}
	}
	return out, nil
}

type krb5PrincipalNameASN1 struct {
	Realm         string `asn1:"general,explicit,tag:0"`
	PrincipalName struct {
		NameType   int32    `asn1:"explicit,tag:0"`
		NameString []string `asn1:"general,explicit,tag:1"`
	} `asn1:"explicit,tag:1"`
}

func parseSANOtherNames(extValue []byte) ([]string, error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(extValue, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, errors.New("malformed SubjectAltName extension")
	}
	var principals []string
	data := seq.Bytes
	for len(data) > 0 {
		var elem asn1.RawValue
		data, err = asn1.Unmarshal(data, &elem)
		if err != nil {
			return nil, fmt.Errorf("malformed SubjectAltName entry: %w", err)
		}
		if elem.Class != asn1.ClassContextSpecific || elem.Tag != sanTagOtherName {
			continue
		}
		principal, ok, parseErr := decodeOtherNamePrincipal(elem.Bytes)
		if parseErr != nil {
			return nil, parseErr
		}
		if ok {
			principals = append(principals, principal)
		}
	}
	return principals, nil
}

func decodeOtherNamePrincipal(raw []byte) (string, bool, error) {
	var typeID asn1.ObjectIdentifier
	rem, idErr := asn1.Unmarshal(raw, &typeID)
	if idErr != nil {
		return "", false, fmt.Errorf("decode SAN otherName OID: %w", idErr)
	}
	var val asn1.RawValue
	rem, valErr := asn1.Unmarshal(rem, &val)
	if valErr != nil || len(rem) != 0 || val.Class != asn1.ClassContextSpecific || val.Tag != otherNameExplicitTag {
		return "", false, errors.New("decode SAN otherName value")
	}
	switch {
	case typeID.Equal(oidMSUserPrincipal()):
		var upn string
		if rest, err := asn1.Unmarshal(val.Bytes, &upn); err != nil || len(rest) != 0 || !utf8.ValidString(upn) || upn == "" {
			return "", false, errors.New("malformed MS UPN SAN value")
		}
		return upn, true, nil
	case typeID.Equal(oidPKINITSAN()):
		var kp krb5PrincipalNameASN1
		if rest, err := asn1.Unmarshal(val.Bytes, &kp); err != nil || len(rest) != 0 || kp.Realm == "" || len(kp.PrincipalName.NameString) == 0 {
			return "", false, errors.New("malformed PKINIT SAN value")
		}
		return strings.Join(kp.PrincipalName.NameString, "/") + "@" + kp.Realm, true, nil
	default:
		return "", false, nil
	}
}
