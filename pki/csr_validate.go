package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Standard X.509 / PKCS#10 OIDs inspected during strict CSR validation.
const (
	oidPKCS9ExtensionRequest = "1.2.840.113549.1.9.14"
	oidMSCertExtensions      = "1.3.6.1.4.1.311.2.1.14"

	oidExtSubjectKeyID   = "2.5.29.14"
	oidExtKeyUsage       = "2.5.29.15"
	oidExtSubjectAltName = "2.5.29.17"
	oidExtExtKeyUsage    = "2.5.29.37"

	oidMSCertTemplateName = "1.3.6.1.4.1.311.20.2"
	oidMSCertTemplateInfo = "1.3.6.1.4.1.311.21.7"
	oidMSAppPolicies      = "1.3.6.1.4.1.311.21.10"

	oidEKUServerAuth = "1.3.6.1.5.5.7.3.1"
	oidCommonName    = "2.5.4.3"

	pkcs10VersionV1   = 0
	generalNameTagDNS = 2
	ia5PrintableMin   = 0x21
	ia5PrintableMax   = 0x7e
)

// ErrCSRValidation is returned when a pending certificate request violates the
// SPN-to-SAN validation policy.
var ErrCSRValidation = errors.New("CSR validation failed")

// CSRValidationPolicy defines the strict constraints applied to a pending CSR
// and its associated AD CS request attributes.
type CSRValidationPolicy struct {
	// AllowedDNSNames is the exact set of FQDNs the requester is authorized to claim.
	AllowedDNSNames []string
	// RequireCNInAllowed rejects CSRs whose Subject CommonName is empty or not in AllowedDNSNames.
	// Even when false, any non-empty CommonName must still belong to AllowedDNSNames.
	RequireCNInAllowed bool
	// DenyRequestAttributesSAN rejects any request whose AD CS RequestAttributes
	// string contains a "SAN:" attribute (defense-in-depth against ESC6).
	DenyRequestAttributesSAN bool
	// AllowServerAuthEKUOnly enforces that if the CSR includes an ExtKeyUsage
	// extension, every OID must be Server Authentication (1.3.6.1.5.5.7.3.1).
	AllowServerAuthEKUOnly bool
}

// CSRValidationResult captures the verified subject and DNS SANs extracted from
// an approved CSR.
type CSRValidationResult struct {
	SubjectCN string
	DNSNames  []string
}

type pkcs10Request struct {
	Raw                      asn1.RawContent
	CertificationRequestInfo pkcs10Info
	SignatureAlgorithm       pkix.AlgorithmIdentifier
	SignatureValue           asn1.BitString
}

type pkcs10Info struct {
	Raw           asn1.RawContent
	Version       int
	Subject       asn1.RawValue
	PublicKey     asn1.RawValue
	RawAttributes []asn1.RawValue `asn1:"tag:0"`
}

type pkcs10Attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

// ValidatePendingRequest performs strict validation of a pending AD CS PKCS#10
// CSR (DER) and Request.RequestAttributes string against policy.
//
// In addition to verifying the CSR signature and x509.CertificateRequest fields,
// it walks the raw PKCS#10 ASN.1 extensionRequest attributes to reject any
// non-dNSName GeneralName choices (such as [0] otherName UPNs or [6] URIs) that
// Go's crypto/x509 parser silently ignores, as well as BasicConstraints or
// unauthorized Extended Key Usages.
func ValidatePendingRequest(rawCSR []byte, requestAttrs string, policy CSRValidationPolicy) (CSRValidationResult, error) {
	if len(rawCSR) == 0 {
		return CSRValidationResult{}, fmt.Errorf("%w: empty CSR payload", ErrCSRValidation)
	}
	if len(rawCSR) > maxCSRFileBytes {
		return CSRValidationResult{}, fmt.Errorf("%w: CSR payload exceeds maximum size of %d bytes", ErrCSRValidation, maxCSRFileBytes)
	}
	if policy.DenyRequestAttributesSAN && hasRequestAttributeSAN(requestAttrs) {
		return CSRValidationResult{}, fmt.Errorf("%w: RequestAttributes contains forbidden SAN attribute", ErrCSRValidation)
	}

	allowed := buildLowerSet(policy.AllowedDNSNames)
	if len(allowed) == 0 {
		return CSRValidationResult{}, fmt.Errorf("%w: computer account has no allowed DNS names in AD", ErrCSRValidation)
	}

	csr, err := x509.ParseCertificateRequest(rawCSR)
	if err != nil {
		return CSRValidationResult{}, fmt.Errorf("%w: parse PKCS#10 CSR: %w", ErrCSRValidation, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return CSRValidationResult{}, fmt.Errorf("%w: invalid CSR signature: %w", ErrCSRValidation, err)
	}

	if err := validateParsedCSRFields(csr, allowed, policy.RequireCNInAllowed); err != nil {
		return CSRValidationResult{}, err
	}
	if err := validateRawPKCS10Extensions(rawCSR, allowed, policy.AllowServerAuthEKUOnly); err != nil {
		return CSRValidationResult{}, err
	}

	dnsNames := make([]string, 0, len(csr.DNSNames))
	for _, d := range csr.DNSNames {
		dnsNames = append(dnsNames, normalizeFQDN(d))
	}
	slices.Sort(dnsNames)
	dnsNames = slices.Compact(dnsNames)

	return CSRValidationResult{
		SubjectCN: normalizeFQDN(csr.Subject.CommonName),
		DNSNames:  dnsNames,
	}, nil
}

// hasRequestAttributeSAN checks AD CS Request.RequestAttributes for a SAN
// attribute using either ":" or "=" separators (MS-WCCE §3.2.1.4.2.1.4.1),
// defending against ESC6 requests such as "SAN:dns=..." or "SAN=dns=...".
func hasRequestAttributeSAN(attrs string) bool {
	for line := range strings.SplitSeq(attrs, "\n") {
		trimmed := strings.TrimSpace(strings.TrimRight(line, "\r"))
		if trimmed == "" {
			continue
		}
		sep := strings.IndexAny(trimmed, ":=")
		if sep > 0 && strings.EqualFold(strings.TrimSpace(trimmed[:sep]), "san") {
			return true
		}
	}
	return false
}

func validateParsedCSRFields(csr *x509.CertificateRequest, allowed map[string]struct{}, requireCN bool) error {
	if len(csr.IPAddresses) > 0 {
		return fmt.Errorf("%w: IP address SANs are forbidden", ErrCSRValidation)
	}
	if len(csr.EmailAddresses) > 0 {
		return fmt.Errorf("%w: email SANs are forbidden", ErrCSRValidation)
	}
	if len(csr.URIs) > 0 {
		return fmt.Errorf("%w: URI SANs are forbidden", ErrCSRValidation)
	}
	if len(csr.DNSNames) == 0 {
		return fmt.Errorf("%w: CSR must request at least one DNS SAN", ErrCSRValidation)
	}

	// Reject multiple CommonName RDNs: Go's pkix.Name.CommonName only reflects
	// the last CN, whereas other parsers may inspect the first.
	cnCount := 0
	for _, attr := range csr.Subject.Names {
		if attr.Type.String() == oidCommonName {
			cnCount++
			if cnCount > 1 {
				return fmt.Errorf("%w: CSR must not contain multiple Subject CommonName RDNs", ErrCSRValidation)
			}
		}
	}

	cn := normalizeFQDN(csr.Subject.CommonName)
	if cn == "" && requireCN {
		return fmt.Errorf("%w: CSR Subject CommonName is required", ErrCSRValidation)
	}
	if cn != "" {
		if _, ok := allowed[cn]; !ok {
			return fmt.Errorf("%w: Subject CN %q is not in allowed SPN DNS names", ErrCSRValidation, csr.Subject.CommonName)
		}
	}

	for _, rawDNS := range csr.DNSNames {
		norm := normalizeFQDN(rawDNS)
		if strings.Contains(norm, "*") {
			return fmt.Errorf("%w: wildcard DNS SAN %q is forbidden", ErrCSRValidation, rawDNS)
		}
		if _, ok := allowed[norm]; !ok {
			return fmt.Errorf("%w: DNS SAN %q is not in allowed SPN DNS names", ErrCSRValidation, rawDNS)
		}
	}
	return nil
}

func validateRawPKCS10Extensions(rawCSR []byte, allowed map[string]struct{}, serverAuthOnly bool) error {
	var req pkcs10Request
	rest, err := asn1.Unmarshal(rawCSR, &req)
	if err != nil {
		return fmt.Errorf("%w: decode raw PKCS#10 ASN.1: %w", ErrCSRValidation, err)
	}
	if len(rest) > 0 {
		return fmt.Errorf("%w: trailing bytes after PKCS#10 CSR", ErrCSRValidation)
	}
	if req.CertificationRequestInfo.Version != pkcs10VersionV1 {
		return fmt.Errorf("%w: unsupported PKCS#10 version %d (want %d)", ErrCSRValidation, req.CertificationRequestInfo.Version, pkcs10VersionV1)
	}

	seenOIDs := make(map[string]struct{}, 8)
	sawSAN := false
	for _, rawAttr := range req.CertificationRequestInfo.RawAttributes {
		var attr pkcs10Attribute
		if _, err := asn1.Unmarshal(rawAttr.FullBytes, &attr); err != nil {
			return fmt.Errorf("%w: decode PKCS#10 attribute: %w", ErrCSRValidation, err)
		}
		oid := attr.Type.String()
		if oid != oidPKCS9ExtensionRequest && oid != oidMSCertExtensions {
			continue
		}
		// RFC 2985 §5.4.2 defines extensionRequest as a single-valued attribute.
		if len(attr.Values) != 1 {
			return fmt.Errorf("%w: CSR extensionRequest attribute must have exactly 1 value (got %d)", ErrCSRValidation, len(attr.Values))
		}
		hasSAN, err := validateExtensionRequestValues(attr.Values, seenOIDs, allowed, serverAuthOnly)
		if err != nil {
			return err
		}
		sawSAN = sawSAN || hasSAN
	}
	if !sawSAN {
		return fmt.Errorf("%w: CSR missing SubjectAltName extension", ErrCSRValidation)
	}
	return nil
}

func validateExtensionRequestValues(values []asn1.RawValue, seenOIDs map[string]struct{}, allowed map[string]struct{}, serverAuthOnly bool) (bool, error) {
	sawSAN := false
	for _, val := range values {
		var exts []pkix.Extension
		rest, err := asn1.Unmarshal(val.FullBytes, &exts)
		if err != nil {
			return false, fmt.Errorf("%w: decode CSR extensions sequence: %w", ErrCSRValidation, err)
		}
		if len(rest) > 0 {
			return false, fmt.Errorf("%w: trailing bytes in CSR extensions", ErrCSRValidation)
		}
		for _, ext := range exts {
			oid := ext.Id.String()
			// RFC 5280 §4.2 forbids duplicate extension OIDs.
			if _, dup := seenOIDs[oid]; dup {
				return false, fmt.Errorf("%w: duplicate CSR extension OID %s", ErrCSRValidation, oid)
			}
			seenOIDs[oid] = struct{}{}
			isSAN, err := validateSingleCSRExtension(ext, allowed, serverAuthOnly)
			if err != nil {
				return false, err
			}
			sawSAN = sawSAN || isSAN
		}
	}
	return sawSAN, nil
}

func validateSingleCSRExtension(ext pkix.Extension, allowed map[string]struct{}, serverAuthOnly bool) (bool, error) {
	oid := ext.Id.String()
	switch oid {
	case oidExtSubjectAltName:
		if err := validateRawSANExtension(ext.Value, allowed); err != nil {
			return false, err
		}
		return true, nil
	case oidExtExtKeyUsage:
		if serverAuthOnly {
			if err := validateServerAuthOnlyEKU(ext.Value); err != nil {
				return false, err
			}
		}
		return false, nil
	case oidExtKeyUsage, oidExtSubjectKeyID, oidMSCertTemplateName, oidMSCertTemplateInfo:
		return false, nil
	case oidMSAppPolicies:
		return false, fmt.Errorf("%w: CSR must not supply msPKI Application Policies extension (%s)", ErrCSRValidation, oid)
	default:
		return false, fmt.Errorf("%w: disallowed CSR extension OID %s", ErrCSRValidation, oid)
	}
}

func validateRawSANExtension(der []byte, allowed map[string]struct{}) error {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil {
		return fmt.Errorf("%w: decode SAN extension: %w", ErrCSRValidation, err)
	}
	if len(rest) > 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return fmt.Errorf("%w: malformed SAN extension structure", ErrCSRValidation)
	}

	remaining := seq.Bytes
	count := 0
	for len(remaining) > 0 {
		var gn asn1.RawValue
		var uErr error
		remaining, uErr = asn1.Unmarshal(remaining, &gn)
		if uErr != nil {
			return fmt.Errorf("%w: decode SAN GeneralName: %w", ErrCSRValidation, uErr)
		}
		if gn.Class != asn1.ClassContextSpecific || gn.Tag != generalNameTagDNS || gn.IsCompound {
			return fmt.Errorf("%w: forbidden SAN GeneralName choice (class=%d tag=%d); only dNSName [2] is permitted", ErrCSRValidation, gn.Class, gn.Tag)
		}
		// RFC 5280 §4.2.1.6: dNSName is an IA5String with no whitespace or
		// control characters; reject invalid bytes rather than silently trimming.
		if !isStrictIA5DNSBytes(gn.Bytes) {
			return fmt.Errorf("%w: raw SAN dNSName %q contains invalid characters", ErrCSRValidation, string(gn.Bytes))
		}
		dnsName := strings.ToLower(strings.TrimSuffix(string(gn.Bytes), "."))
		if _, ok := allowed[dnsName]; !ok {
			return fmt.Errorf("%w: raw SAN dNSName %q is not in allowed SPN DNS names", ErrCSRValidation, string(gn.Bytes))
		}
		count++
	}
	if count == 0 {
		return fmt.Errorf("%w: SAN extension contains no dNSName entries", ErrCSRValidation)
	}
	return nil
}

func isStrictIA5DNSBytes(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	for _, b := range raw {
		if b < ia5PrintableMin || b > ia5PrintableMax {
			return false
		}
	}
	return true
}

func validateServerAuthOnlyEKU(der []byte) error {
	var oids []asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(der, &oids)
	if err != nil {
		return fmt.Errorf("%w: decode EKU extension: %w", ErrCSRValidation, err)
	}
	if len(rest) > 0 || len(oids) == 0 {
		return fmt.Errorf("%w: malformed EKU extension", ErrCSRValidation)
	}
	for _, oid := range oids {
		if oid.String() != oidEKUServerAuth {
			return fmt.Errorf("%w: forbidden EKU OID %s (only ServerAuth %s is permitted)", ErrCSRValidation, oid.String(), oidEKUServerAuth)
		}
	}
	return nil
}
