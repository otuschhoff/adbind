// Package adtls provides hardened X.509 client-certificate loading, strict CA
// bundle parsing, server trust-policy verification, and handshake evidence
// recording for LDAPS mTLS, Kerberos PKINIT, and downstream Active Directory
// CLI applications.
package adtls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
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
	maxCertFileBytes        = 1 << 20
	maxKeyFileBytes         = 256 << 10
	maxCABundleBytes        = 4 << 20
	maxCABundleCerts        = 512
	ed25519StrengthBits     = 256
	sanTagOtherName         = 0
	otherNameExplicitTag    = 0
	oidSubjectAltNameString = "2.5.29.17"
	oidPKINITClientAuth     = "1.3.6.1.5.2.3.4"
	oidMSSmartcardLogon     = "1.3.6.1.4.1.311.20.2.2"
	oidMSUserPrincipal      = "1.3.6.1.4.1.311.20.2.3"
	oidPKINITSAN            = "1.3.6.1.5.2.2"
)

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
	Subject              string
	Issuer               string
	SHA256               string
	NotBefore            time.Time
	NotAfter             time.Time
	PublicKeyAlgorithm   string
	SignatureAlgorithm   string
	PublicKey            string
	ClassicalKeyStrength int
}

// DescribeCertificate builds a detached [CertificateInfo] snapshot for cert.
func DescribeCertificate(cert *x509.Certificate) *CertificateInfo {
	if cert == nil {
		return nil
	}
	sum := sha256.Sum256(cert.Raw)
	pubDesc, bits := describePublicKey(cert.PublicKey)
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

func describePublicKey(pub crypto.PublicKey) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		return fmt.Sprintf("RSA-%d", bits), bits
	case *ecdsa.PublicKey:
		bits := k.Curve.Params().BitSize
		return fmt.Sprintf("ECDSA-%s", k.Curve.Params().Name), bits
	case ed25519.PublicKey:
		return "Ed25519", ed25519StrengthBits
	default:
		return fmt.Sprintf("%T", pub), 0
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
	for i, der := range cert.Certificate {
		if len(der) == 0 {
			return nil, fmt.Errorf("client certificate chain entry %d is empty", i)
		}
		if _, parseErr := x509.ParseCertificate(der); parseErr != nil {
			return nil, fmt.Errorf("parse client certificate chain entry %d: %w", i, parseErr)
		}
		chain[i] = slices.Clone(der)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, fmt.Errorf("parse client leaf certificate: %w", err)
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
		return nil, errors.New("client certificate private key is nil")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("client certificate private key does not implement crypto.Signer")
	}
	if isNilInterface(signer.Public()) {
		return nil, errors.New("client certificate signer returned nil public key")
	}
	return signer, nil
}

func verifySignerMatchesLeaf(signer crypto.Signer, leaf *x509.Certificate) error {
	pub := signer.Public()
	eq, ok := pub.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !eq.Equal(leaf.PublicKey) {
		return errors.New("client certificate private key does not match leaf public key")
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
// and Extended Key Usage according to usage.
func ValidateClientCertificate(cert *tls.Certificate, usage ClientCertUsage, now time.Time) error {
	cloned, err := CloneClientCertificate(cert)
	if err != nil {
		return err
	}
	leaf := cloned.Leaf
	if now.IsZero() {
		now = time.Now()
	}
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("client certificate is not valid before %s", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("client certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("client certificate lacks KeyUsageDigitalSignature")
	}
	switch usage {
	case ClientCertTLS:
		return validateClientTLSEKU(leaf)
	case ClientCertPKINIT:
		return validateClientPKINITEKU(leaf)
	default:
		return fmt.Errorf("unsupported client certificate usage %q", usage)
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
	return errors.New("client certificate lacks ExtKeyUsageClientAuth")
}

func validateClientPKINITEKU(leaf *x509.Certificate) error {
	for _, oid := range leaf.UnknownExtKeyUsage {
		if s := oid.String(); s == oidPKINITClientAuth || s == oidMSSmartcardLogon {
			return nil
		}
	}
	return errors.New("client certificate lacks PKINIT (1.3.6.1.5.2.3.4) or Smartcard Logon (1.3.6.1.4.1.311.20.2.2) EKU")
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

// ParseCABundlePEM strictly decodes PEM-encoded X.509 certificates, rejecting
// empty bundles, non-CERTIFICATE PEM blocks, trailing non-whitespace data,
// malformed DER certificates, and bundles exceeding 512 certificates.
func ParseCABundlePEM(body []byte) ([][]byte, error) {
	rest := body
	var certs [][]byte
	for {
		trimmed := strings.TrimSpace(string(rest))
		if trimmed == "" {
			break
		}
		block, remaining := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("malformed or truncated PEM data in certificate bundle")
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block type %q (only CERTIFICATE allowed)", block.Type)
		}
		if len(block.Headers) != 0 {
			return nil, errors.New("unexpected PEM headers in certificate block")
		}
		if len(certs) >= maxCABundleCerts {
			return nil, fmt.Errorf("certificate bundle exceeds %d certificates", maxCABundleCerts)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, fmt.Errorf("parse X.509 certificate %d: %w", len(certs)+1, err)
		}
		certs = append(certs, slices.Clone(block.Bytes))
		rest = remaining
	}
	if len(certs) == 0 {
		return nil, errors.New("certificate bundle contains no certificates")
	}
	return certs, nil
}

// ExtractCertificatePrincipals extracts Active Directory UPN
// (1.3.6.1.4.1.311.20.2.3) and RFC 4556 PKINIT SAN (1.3.6.1.5.2.2) principal
// names from cert's Subject Alternative Name extension, deduplicated in order.
func ExtractCertificatePrincipals(cert *x509.Certificate) ([]string, error) {
	if cert == nil {
		return nil, errors.New("certificate is nil")
	}
	var out []string
	seen := make(map[string]struct{})
	for _, ext := range cert.Extensions {
		if ext.Id.String() != oidSubjectAltNameString {
			continue
		}
		names, err := parseSANOtherNames(ext.Value)
		if err != nil {
			return nil, err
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

type otherNameASN1 struct {
	TypeID asn1.ObjectIdentifier
	Value  asn1.RawValue `asn1:"explicit,tag:0"`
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
	var on otherNameASN1
	if rest, err := asn1.UnmarshalWithParams(raw, &on, "tag:0"); err != nil || len(rest) != 0 {
		// Fall back to direct sequence content unmarshal (implicit GeneralName [0]).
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
		on = otherNameASN1{TypeID: typeID, Value: val}
	}
	switch on.TypeID.String() {
	case oidMSUserPrincipal:
		var upn string
		if rest, err := asn1.Unmarshal(on.Value.Bytes, &upn); err != nil || len(rest) != 0 || !utf8.ValidString(upn) || upn == "" {
			return "", false, errors.New("malformed MS UPN SAN value")
		}
		return upn, true, nil
	case oidPKINITSAN:
		var kp krb5PrincipalNameASN1
		if rest, err := asn1.Unmarshal(on.Value.Bytes, &kp); err != nil || len(rest) != 0 || kp.Realm == "" || len(kp.PrincipalName.NameString) == 0 {
			return "", false, errors.New("malformed PKINIT SAN value")
		}
		return strings.Join(kp.PrincipalName.NameString, "/") + "@" + kp.Realm, true, nil
	default:
		return "", false, nil
	}
}
