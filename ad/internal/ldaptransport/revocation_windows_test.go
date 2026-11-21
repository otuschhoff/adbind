package ldaptransport

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNativeStrictRevocationWithLocalCRL(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		authority := newTestAuthority(t, nil)
		var body []byte
		ready := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			<-ready
			w.Header().Set("Content-Type", "application/pkix-crl")
			if _, err := w.Write(body); err != nil {
				t.Errorf("write local CRL: %v", err)
			}
		}))
		certificate := authority.Server(t, "dc.example.test", func(c *x509.Certificate) {
			c.CRLDistributionPoints = []string{server.URL + "/ca.crl"}
		})
		list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour)}
		if revoked {
			list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: certificate.Leaf.SerialNumber, RevocationTime: time.Now().Add(-time.Minute)}}
		}
		var err error
		body, err = x509.CreateRevocationList(rand.Reader, list, authority.Certificate, authority.Key)
		close(ready)
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		trust, err := NewTrustFromPEM(Policy{CAFile: "synthetic.pem", Revocation: "strict"}, authority.PEM())
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate.Leaf, authority.Certificate}}
		err = trust.verify(state, "dc.example.test")
		server.Close()
		if (!revoked && err != nil) || (revoked && (err == nil || !strings.Contains(err.Error(), "0x00000004"))) {
			t.Fatalf("native CRL revocation=%v: %v", revoked, err)
		}
	}
}
