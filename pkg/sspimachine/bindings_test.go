package sspimachine

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"testing"

	"github.com/otuschhoff/adbind/internal/testcert"
)

func TestSSPIEndpointChannelBindingLayoutAndSignatureHashes(t *testing.T) {
	ca := testcert.NewAuthority(t, nil)
	leaf := ca.Server(t, "dc.example.test", nil).Leaf
	for _, algorithm := range []x509.SignatureAlgorithm{x509.SHA1WithRSA, x509.SHA256WithRSA, x509.ECDSAWithSHA384, x509.SHA512WithRSAPSS} {
		cert := *leaf
		cert.SignatureAlgorithm = algorithm
		state := &tls.ConnectionState{
			HandshakeComplete: true, Version: tls.VersionTLS13,
			PeerCertificates: []*x509.Certificate{&cert}, VerifiedChains: [][]*x509.Certificate{{&cert, ca.Certificate}},
		}
		binding, err := channelBindings(state, "dc.example.test")
		if err != nil {
			t.Fatal(err)
		}
		var expected []byte
		switch algorithm {
		case x509.ECDSAWithSHA384:
			sum := sha512.Sum384(cert.Raw)
			expected = sum[:]
		case x509.SHA512WithRSAPSS:
			sum := sha512.Sum512(cert.Raw)
			expected = sum[:]
		default:
			sum := sha256.Sum256(cert.Raw)
			expected = sum[:]
		}
		if !bytes.Equal(binding[:24], make([]byte, 24)) || binary.LittleEndian.Uint32(binding[28:]) != 32 ||
			int(binary.LittleEndian.Uint32(binding[24:])) != len(binding)-32 ||
			!bytes.Equal(binding[32:], append([]byte("tls-server-end-point:"), expected...)) {
			t.Fatal("incorrect RFC 5929/SEC_CHANNEL_BINDINGS output", algorithm)
		}
	}
}

func TestSSPIChannelBindingRequiresActualVerifiedPeer(t *testing.T) {
	ca := testcert.NewAuthority(t, nil)
	leaf := ca.Server(t, "dc.example.test", nil).Leaf
	other := ca.Server(t, "dc.example.test", nil).Leaf
	for _, mutate := range []func(*tls.ConnectionState){
		func(s *tls.ConnectionState) { s.HandshakeComplete = false },
		func(s *tls.ConnectionState) { s.Version = tls.VersionTLS11 },
		func(s *tls.ConnectionState) { s.VerifiedChains = nil },
		func(s *tls.ConnectionState) { s.PeerCertificates = nil },
		func(s *tls.ConnectionState) { s.PeerCertificates = []*x509.Certificate{nil} },
		func(s *tls.ConnectionState) { s.VerifiedChains = [][]*x509.Certificate{{other}} },
		func(s *tls.ConnectionState) {
			copy := *leaf
			copy.SignatureAlgorithm = x509.PureEd25519
			s.PeerCertificates, s.VerifiedChains = []*x509.Certificate{&copy}, [][]*x509.Certificate{{&copy}}
		},
	} {
		state := &tls.ConnectionState{
			HandshakeComplete: true, Version: tls.VersionTLS12,
			PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca.Certificate}},
		}
		mutate(state)
		if _, err := channelBindings(state, "dc.example.test"); err == nil {
			t.Fatal("unverified/unsupported TLS binding accepted")
		}
	}
	state := &tls.ConnectionState{
		HandshakeComplete: true, Version: tls.VersionTLS12,
		PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}},
	}
	if _, err := channelBindings(state, "other.example.test"); err == nil {
		t.Fatal("wrong-host TLS binding accepted")
	}
	if _, err := channelBindings(nil, "dc.example.test"); err == nil {
		t.Fatal("absent TLS accepted")
	}
}
