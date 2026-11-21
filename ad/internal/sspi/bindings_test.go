package sspi

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"testing"
)

func TestChannelBindingsWire(t *testing.T) {
	const hostname = "dc.example.test"
	const header = "000000000000000000000000000000000000000000000000"
	const prefix = "746c732d7365727665722d656e642d706f696e743a"
	for _, test := range []struct {
		name string
		alg  x509.SignatureAlgorithm
		wire string
	}{
		{"sha1-upgraded", x509.SHA1WithRSA, "3500000020000000" + prefix + "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"sha384", x509.ECDSAWithSHA384, "4500000020000000" + prefix + "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"},
		{"sha512", x509.SHA512WithRSAPSS, "5500000020000000" + prefix + "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"},
		{"unsupported", x509.PureEd25519, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Only the already-verified certificate fields consumed by ChannelBindings are modeled here.
			leaf := &x509.Certificate{Raw: []byte("abc"), DNSNames: []string{hostname}, SignatureAlgorithm: test.alg}
			state := &tls.ConnectionState{
				Version: tls.VersionTLS12, HandshakeComplete: true,
				PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}},
			}
			got, err := ChannelBindings(state, hostname)
			if test.wire == "" {
				if err == nil || got != nil {
					t.Fatalf("unsupported hash: got %x, %v", got, err)
				}
				return
			}
			want, decodeErr := hex.DecodeString(header + test.wire)
			if decodeErr != nil {
				t.Fatal(decodeErr)
			}
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("ChannelBindings = %x, %v; want %x", got, err, want)
			}
		})
	}
}
