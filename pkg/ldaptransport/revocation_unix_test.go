//go:build !windows

package ldaptransport

import (
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/testcert"
	"golang.org/x/crypto/ocsp"
)

func TestStrictRevocationOCSP(t *testing.T) {
	authority := testcert.NewAuthority(t, nil)
	certificate := authority.Server(t, "dc.example.test", nil)
	trust, err := NewTrustFromPEM(Policy{CAFile: "fixture.pem", Revocation: "strict"}, authority.PEM())
	if err != nil {
		t.Fatal(err)
	}
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate.Leaf, authority.Certificate}, VerifiedChains: [][]*x509.Certificate{{certificate.Leaf, authority.Certificate}}}
	if trust.verify(state, "dc.example.test") == nil {
		t.Fatal("missing OCSP accepted")
	}
	for _, scenario := range []string{"good", "revoked", "unknown", "stale", "future", "wrong-serial", "bad-signature", "missing-next-update"} {
		reply := ocsp.Response{Status: ocsp.Good, SerialNumber: certificate.Leaf.SerialNumber, ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Minute)}
		switch scenario {
		case "revoked":
			reply.Status = ocsp.Revoked
		case "unknown":
			reply.Status = ocsp.Unknown
		case "stale":
			reply.NextUpdate = time.Now().Add(-time.Second)
		case "future":
			reply.ThisUpdate = time.Now().Add(time.Minute)
		case "wrong-serial":
			reply.SerialNumber = new(big.Int).Add(reply.SerialNumber, big.NewInt(1))
		case "missing-next-update":
			reply.NextUpdate = time.Time{}
		}
		packet, err := ocsp.CreateResponse(authority.Certificate, authority.Certificate, reply, authority.Key)
		if err != nil {
			t.Fatal(err)
		}
		if scenario == "bad-signature" {
			packet[len(packet)-1] ^= 1
		}
		state.OCSPResponse = packet
		err = trust.verify(state, "dc.example.test")
		if (err == nil) != (scenario == "good") {
			t.Fatalf("OCSP scenario %s classified incorrectly: %v", scenario, err)
		}
	}
}
