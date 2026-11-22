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
	sha256Digest := sha256.Sum256(leaf.Raw)
	sha384Digest := sha512.Sum384(leaf.Raw)
	sha512Digest := sha512.Sum512(leaf.Raw)
	for _, tc := range []struct {
		algorithm x509.SignatureAlgorithm
		digest    []byte
	}{
		{algorithm: x509.SHA1WithRSA, digest: sha256Digest[:]},
		{algorithm: x509.SHA256WithRSA, digest: sha256Digest[:]},
		{algorithm: x509.ECDSAWithSHA384, digest: sha384Digest[:]},
		{algorithm: x509.SHA512WithRSAPSS, digest: sha512Digest[:]},
	} {
		t.Run(tc.algorithm.String(), func(t *testing.T) {
			cert := *leaf
			cert.SignatureAlgorithm = tc.algorithm
			state := &tls.ConnectionState{
				HandshakeComplete: true, Version: tls.VersionTLS13,
				PeerCertificates: []*x509.Certificate{&cert}, VerifiedChains: [][]*x509.Certificate{{&cert, ca.Certificate}},
			}
			binding, err := channelBindings(state, "dc.example.test")
			if err != nil {
				t.Fatal(err)
			}
			if len(binding) < 32 || !bytes.Equal(binding[:24], make([]byte, 24)) || binary.LittleEndian.Uint32(binding[28:]) != 32 ||
				int(binary.LittleEndian.Uint32(binding[24:])) != len(binding)-32 ||
				!bytes.Equal(binding[32:], append([]byte("tls-server-end-point:"), tc.digest...)) {
				t.Fatal("incorrect RFC 5929/SEC_CHANNEL_BINDINGS output")
			}
		})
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
			cert := *leaf
			cert.SignatureAlgorithm = x509.PureEd25519
			s.PeerCertificates, s.VerifiedChains = []*x509.Certificate{&cert}, [][]*x509.Certificate{{&cert}}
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
