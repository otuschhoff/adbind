package ldapcert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSuppliedCertificateCryptographicAndUsageChecks(t *testing.T) {
	now := time.Now()
	strong, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// This deliberately weak, public test fixture must never be used outside this rejection case.
	weakPEM, err := os.ReadFile("testdata/rsa1024-test-key.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(weakPEM)
	if block == nil {
		t.Fatal("invalid weak RSA fixture PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	weak, ok := parsed.(*rsa.PrivateKey)
	if !ok || weak.N.BitLen() != 1024 {
		t.Fatal("weak RSA fixture must be exactly 1024 bits")
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name           string
		edit           func(*x509.Certificate)
		weak, mismatch bool
	}{
		{"valid", func(*x509.Certificate) {}, false, false},
		{"expired", func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Minute) }, false, false},
		{"future", func(c *x509.Certificate) { c.NotBefore = now.Add(time.Minute) }, false, false},
		{"no-san", func(c *x509.Certificate) { c.DNSNames = nil }, false, false},
		{"ca", func(c *x509.Certificate) { c.IsCA = true; c.BasicConstraintsValid = true }, false, false},
		{"client-only", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }, false, false},
		{"no-eku", func(c *x509.Certificate) { c.ExtKeyUsage = nil }, false, false},
		{"sha1", func(c *x509.Certificate) { c.SignatureAlgorithm = x509.ECDSAWithSHA1 }, false, false},
		{"rsa1024", func(*x509.Certificate) {}, true, false},
		{"mismatched-key", func(*x509.Certificate) {}, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			template := &x509.Certificate{
				SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"},
			}
			test.edit(template)
			var key crypto.Signer = strong
			if test.weak {
				key = weak
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			if test.mismatch {
				key = other
			}
			private, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(private)
			keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
			defer clear(keyPEM)
			_, err = parse(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM, now, false, "")
			if (err == nil) != (test.name == "valid") {
				t.Fatal("certificate policy decision mismatch", err)
			}
		})
	}
}

func TestUnixPrivateInputsRejectSymlinksAndPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix ownership/mode qualification; native ACL tests cover Windows")
	}
	opts := options(t)
	material, err := Provision(opts)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "key-link")
	if err := os.Symlink(material.Path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivate(link); err == nil {
		t.Fatal("symlink private input accepted")
	}
	root, openErr := os.OpenRoot(opts.Directory)
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(func() {
		if closeErr := root.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	keyFile := filepath.Base(material.Path)
	if chmodErr := root.Chmod(keyFile, 0o644); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	if _, err := readPrivate(material.Path); err == nil {
		t.Fatal("publicly readable key accepted")
	}
	if chmodErr := root.Chmod(keyFile, 0o400); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	opts.CertificateFile, opts.KeyFile, opts.Directory = material.Path, material.Path, ""
	if _, err := Provision(opts); err != nil {
		t.Fatal("read-only supplied key rejected", err)
	}
}

func TestRetainedGeneratedSignatureCorruptionIsRejected(t *testing.T) {
	opts := options(t)
	material, err := Provision(opts)
	if err != nil {
		t.Fatal(err)
	}
	body, err := readPrivate(material.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	block, remainder := pem.Decode(body)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("generated certificate PEM missing")
	}
	block.Bytes[len(block.Bytes)-1] ^= 1
	corrupt := append(pem.EncodeToMemory(block), remainder...)
	defer clear(corrupt)
	if _, err := parse(corrupt, corrupt, opts.Now, true, material.Path); err == nil {
		t.Fatal("retained generated identity accepted a corrupt self-signature")
	}
	if bytes.Equal(body, corrupt) {
		t.Fatal("fixture did not change signature")
	}
}
