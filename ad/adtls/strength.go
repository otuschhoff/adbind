package adtls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
)

// NIST SP 800-57 Part 1 Rev. 5 Table 2 classical security strength tiers (bits).
const (
	strengthBits80  = 80
	strengthBits112 = 112
	strengthBits128 = 128
	strengthBits192 = 192
	strengthBits256 = 256

	rsaBits80  = 1024
	rsaBits112 = 2048
	rsaBits128 = 3072
	rsaBits192 = 7680
	rsaBits256 = 15360

	ecdsaBits80  = 160
	ecdsaBits112 = 224
	ecdsaBits128 = 256
	ecdsaBits192 = 384
	ecdsaBits256 = 512
)

// TLSStrengthAssessment summarizes the NIST SP 800-57 Part 1 Rev. 5 classical
// security strength of a negotiated TLS connection and its certificate chain.
type TLSStrengthAssessment struct {
	OverallBits        int
	CipherBits         int
	KeyExchange        string
	KeyExchangeBits    int
	CertificateKeyBits int
	CertificateSigBits int
	// VerifiedChainBits is the minimum of CertificateKeyBits and
	// CertificateSigBits (when present) when state carries verified chains,
	// or 0 otherwise.
	VerifiedChainBits int
	UnavailableReason string
}

// PublicKeyStrength returns a human-readable key description and its NIST
// SP 800-57 Part 1 Rev. 5 Table 2 classical security strength in bits (rounding
// down between tiers). Unknown or unsupported keys return strength 0.
func PublicKeyStrength(pub crypto.PublicKey) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return "RSA-0", 0
		}
		bits := k.N.BitLen()
		return fmt.Sprintf("RSA-%d", bits), rsaClassicalStrength(bits)
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return "ECDSA-unknown", 0
		}
		params := k.Params()
		name := params.Name
		if name == "" {
			name = fmt.Sprintf("%d", params.BitSize)
		}
		return fmt.Sprintf("ECDSA-%s", name), ecdsaClassicalStrength(params.BitSize)
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "Ed25519-invalid", 0
		}
		return "Ed25519", strengthBits128
	default:
		return fmt.Sprintf("%T", pub), 0
	}
}

func publicKeyStrengthBits(pub crypto.PublicKey) int {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return 0
		}
		return rsaClassicalStrength(k.N.BitLen())
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return 0
		}
		return ecdsaClassicalStrength(k.Params().BitSize)
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return 0
		}
		return strengthBits128
	default:
		return 0
	}
}

func rsaClassicalStrength(modBits int) int {
	switch {
	case modBits >= rsaBits256:
		return strengthBits256
	case modBits >= rsaBits192:
		return strengthBits192
	case modBits >= rsaBits128:
		return strengthBits128
	case modBits >= rsaBits112:
		return strengthBits112
	case modBits >= rsaBits80:
		return strengthBits80
	default:
		return 0
	}
}

func ecdsaClassicalStrength(curveBits int) int {
	switch {
	case curveBits >= ecdsaBits256:
		return strengthBits256
	case curveBits >= ecdsaBits192:
		return strengthBits192
	case curveBits >= ecdsaBits128:
		return strengthBits128
	case curveBits >= ecdsaBits112:
		return strengthBits112
	case curveBits >= ecdsaBits80:
		return strengthBits80
	default:
		return 0
	}
}

// SignatureStrength returns the NIST SP 800-57 Part 1 Rev. 5 classical
// collision-resistance strength (in bits) of alg's hash/signature algorithm.
// Deprecated or unknown algorithms (MD2, MD5, SHA-1, Unknown) return 0.
func SignatureStrength(alg x509.SignatureAlgorithm) int {
	switch alg {
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		return strengthBits256
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		return strengthBits192
	case x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.ECDSAWithSHA256, x509.DSAWithSHA256, x509.PureEd25519:
		return strengthBits128
	case x509.UnknownSignatureAlgorithm,
		x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA,
		x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return 0
	default:
		return 0
	}
}

// CipherStrength returns the NIST SP 800-57 Part 1 Rev. 5 classical symmetric
// cipher strength (in bits) for a TLS cipher suite ID. It evaluates symmetric
// encryption strength only (independent of TLS 1.2 CBC/SHA-1 MAC deprecation);
// callers enforcing modern TLS baselines should restrict cipher suites separately.
// Weak or unknown suites return 0.
func CipherStrength(suite uint16) int {
	switch suite {
	case tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_RSA_WITH_AES_256_CBC_SHA:
		return strengthBits256
	case tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA:
		return strengthBits128
	case tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:
		return strengthBits112
	default:
		return 0
	}
}

// KeyExchangeStrength returns the key-exchange mechanism label and its NIST
// SP 800-57 Part 1 Rev. 5 classical security strength in bits for state.
// For hybrid post-quantum ML-KEM groups, it reports the classical component
// strength. For TLS 1.2 RSA key transport suites, it uses the peer leaf RSA
// public key strength.
func KeyExchangeStrength(state tls.ConnectionState) (string, int) {
	switch state.CurveID {
	case tls.CurveP256:
		return "P-256", strengthBits128
	case tls.CurveP384:
		return "P-384", strengthBits192
	case tls.CurveP521:
		return "P-521", strengthBits256
	case tls.X25519:
		return "X25519", strengthBits128
	case tls.X25519MLKEM768:
		return "X25519MLKEM768", strengthBits128
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768", strengthBits128
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024", strengthBits192
	case 0:
		return rsaKeyExchangeStrength(state)
	default:
		return state.CurveID.String(), 0
	}
}

func rsaKeyExchangeStrength(state tls.ConnectionState) (string, int) {
	if !isRSAKeyExchangeCipher(state.CipherSuite) {
		return "", 0
	}
	if len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return "RSA", 0
	}
	rsaPub, ok := state.PeerCertificates[0].PublicKey.(*rsa.PublicKey)
	if !ok {
		return "RSA", 0
	}
	desc, bits := PublicKeyStrength(rsaPub)
	return desc, bits
}

func isRSAKeyExchangeCipher(suite uint16) bool {
	switch suite {
	case tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:
		return true
	default:
		return false
	}
}

// AssessTLSStrength computes the overall NIST SP 800-57 Part 1 Rev. 5 classical
// security strength of state as the minimum of cipher strength, key exchange
// strength, and certificate chain key + non-anchor signature strengths. When
// any required component cannot be assessed, OverallBits is 0 and
// UnavailableReason explains why.
func AssessTLSStrength(state tls.ConnectionState) TLSStrengthAssessment {
	kexName, kexBits := KeyExchangeStrength(state)
	res := TLSStrengthAssessment{
		CipherBits:      CipherStrength(state.CipherSuite),
		KeyExchange:     kexName,
		KeyExchangeBits: kexBits,
	}

	keyBits, sigBits, hasSig, chainReason := assessChainStrength(state)
	res.CertificateKeyBits = keyBits
	res.CertificateSigBits = sigBits
	if len(state.PeerCertificates) > 0 && len(state.VerifiedChains) > 0 && keyBits > 0 {
		res.VerifiedChainBits = keyBits
		if sigBits > 0 {
			res.VerifiedChainBits = min(res.VerifiedChainBits, sigBits)
		}
	}

	var reasons []string
	if res.CipherBits == 0 {
		reasons = append(reasons, fmt.Sprintf("unsupported cipher suite 0x%04x", state.CipherSuite))
	}
	if res.KeyExchangeBits == 0 {
		reasons = append(reasons, "unknown key exchange strength")
	}
	if chainReason != "" {
		reasons = append(reasons, chainReason)
	}
	if len(reasons) > 0 {
		res.UnavailableReason = strings.Join(reasons, "; ")
		return res
	}

	overall := min(res.CipherBits, res.KeyExchangeBits, res.CertificateKeyBits)
	if hasSig {
		overall = min(overall, res.CertificateSigBits)
	}
	res.OverallBits = overall
	return res
}

func assessChainStrength(state tls.ConnectionState) (int, int, bool, string) {
	if len(state.VerifiedChains) > 0 {
		return bestVerifiedChainStrength(state.VerifiedChains)
	}
	if len(state.PeerCertificates) == 0 {
		return 0, 0, false, "no peer certificates available"
	}
	hasAnchor := peerChainHasVerifiedAnchor(state.PeerCertificates)
	keyBits, sigBits, hasSig, ok := evaluateSingleChain(state.PeerCertificates, hasAnchor)
	if !ok {
		return keyBits, sigBits, hasSig, "certificate chain has unsupported key or signature algorithm"
	}
	return keyBits, sigBits, hasSig, ""
}

func peerChainHasVerifiedAnchor(peer []*x509.Certificate) bool {
	if len(peer) == 0 {
		return false
	}
	last := peer[len(peer)-1]
	if !isSelfSigned(last) {
		return false
	}
	if len(peer) == 1 {
		return true
	}
	prev := peer[len(peer)-2]
	return prev != nil && bytes.Equal(prev.RawIssuer, last.RawSubject) && prev.CheckSignatureFrom(last) == nil
}

func bestVerifiedChainStrength(chains [][]*x509.Certificate) (int, int, bool, string) {
	bestOverall := 0
	bestKey := 0
	bestSig := 0
	bestHasSig := false
	for _, chain := range chains {
		keyBits, sigBits, hasSig, ok := evaluateSingleChain(chain, true)
		if !ok {
			continue
		}
		overall := keyBits
		if hasSig {
			overall = min(overall, sigBits)
		}
		if overall > bestOverall {
			bestOverall = overall
			bestKey = keyBits
			bestSig = sigBits
			bestHasSig = hasSig
		}
	}
	if bestOverall == 0 {
		return 0, 0, false, "verified certificate chain has unsupported key or signature algorithm"
	}
	return bestKey, bestSig, bestHasSig, ""
}

func evaluateSingleChain(chain []*x509.Certificate, hasAnchor bool) (int, int, bool, bool) {
	minKey, ok := minChainKeyStrength(chain)
	if !ok {
		return 0, 0, false, false
	}
	nonAnchorCount := len(chain)
	if hasAnchor {
		nonAnchorCount = len(chain) - 1
	}
	if nonAnchorCount == 0 {
		return minKey, 0, false, true
	}
	minSig, sigOK := minChainSignatureStrength(chain[:nonAnchorCount])
	return minKey, minSig, true, sigOK
}

func minChainKeyStrength(chain []*x509.Certificate) (int, bool) {
	if len(chain) == 0 {
		return 0, false
	}
	minKey := 0
	for _, cert := range chain {
		if cert == nil {
			return 0, false
		}
		kb := publicKeyStrengthBits(cert.PublicKey)
		if kb == 0 {
			return 0, false
		}
		if minKey == 0 || kb < minKey {
			minKey = kb
		}
	}
	return minKey, true
}

func minChainSignatureStrength(certs []*x509.Certificate) (int, bool) {
	minSig := 0
	for _, cert := range certs {
		sb := SignatureStrength(cert.SignatureAlgorithm)
		if sb == 0 {
			return 0, false
		}
		if minSig == 0 || sb < minSig {
			minSig = sb
		}
	}
	return minSig, true
}
