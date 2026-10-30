package ldaptransport

import (
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

// DER returns a synthetic public certificate, optionally of an exact byte size.
func testDER(t testing.TB, size int) []byte {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic certificate mapping"},
		NotBefore: time.Unix(1, 0), NotAfter: time.Unix(2, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	padding := 0
	for range 8 {
		if padding > 0 {
			template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}, Value: make([]byte, padding)}}
		}
		der, err := x509.CreateCertificate(nil, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		if size == 0 || len(der) == size {
			return der
		}
		padding += size - len(der)
		if padding < 1 {
			t.Fatal("requested synthetic certificate size is too small", size)
		}
	}
	t.Fatal("could not generate exact synthetic certificate size", size)
	return nil
}
