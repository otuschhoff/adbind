package sspimachine

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
)

// RFC 5929 tls-server-end-point, encoded as SEC_CHANNEL_BINDINGS.
func channelBindings(state *tls.ConnectionState, host string) ([]byte, error) {
	bindings, err := encodeEndpointBinding(state, host)
	if err != nil {
		return bindings, fmt.Errorf("encode SSPI TLS channel bindings: %w", err)
	}
	return bindings, nil
}

func encodeEndpointBinding(state *tls.ConnectionState, host string) ([]byte, error) {
	if state == nil || !state.HandshakeComplete || state.Version < tls.VersionTLS12 ||
		len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 ||
		len(state.VerifiedChains[0]) == 0 {
		return nil, errors.New("SSPI TLS channel binding requires the verified connection certificate")
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil || state.VerifiedChains[0][0] == nil || !leaf.Equal(state.VerifiedChains[0][0]) {
		return nil, errors.New("SSPI channel binding certificate differs from the verified TLS peer")
	}
	if err := leaf.VerifyHostname(host); err != nil {
		return nil, errors.New("SSPI channel binding requires the exact verified DC hostname")
	}

	var digest []byte
	switch leaf.SignatureAlgorithm { //nolint:exhaustive // Any unsupported signature, including future algorithms, is rejected.
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1,
		x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.ECDSAWithSHA256:
		sum := sha256.Sum256(leaf.Raw)
		digest = sum[:]
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		sum := sha512.Sum384(leaf.Raw)
		digest = sum[:]
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		sum := sha512.Sum512(leaf.Raw)
		digest = sum[:]
	default:
		return nil, errors.New("SSPI TLS channel binding certificate signature hash is unsupported")
	}

	const (
		prefix                          = "tls-server-end-point:"
		headerLen                       = 32
		secChannelBindingsAppDataLenOff = 24
		secChannelBindingsAppDataOff    = 28
	)
	binding := make([]byte, headerLen+len(prefix)+len(digest))
	//nolint:gosec // The fixed prefix and supported hash sizes bound the conversion.
	binary.LittleEndian.PutUint32(binding[secChannelBindingsAppDataLenOff:], uint32(len(prefix)+len(digest)))
	binary.LittleEndian.PutUint32(binding[secChannelBindingsAppDataOff:], headerLen)
	copy(binding[headerLen:], prefix)
	copy(binding[headerLen+len(prefix):], digest)
	return binding, nil
}
