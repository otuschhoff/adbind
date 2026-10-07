package config

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/testcert"
)

func TestSyslogClientCertificateRejectsInvalidIdentity(t *testing.T) {
	authority := testcert.NewAuthority(t, nil)
	fixtures := []struct {
		name     string
		mutate   func(*x509.Certificate)
		mismatch bool
	}{
		{name: "server-only"},
		{name: "expired", mutate: func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			c.NotAfter = time.Now().Add(-time.Minute)
		}},
		{name: "not-yet-valid", mutate: func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			c.NotBefore = time.Now().Add(time.Minute)
		}},
		{name: "CA", mutate: func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			c.IsCA, c.BasicConstraintsValid = true, true
		}},
		{name: "mismatched-key", mutate: func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}, mismatch: true},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			certificate := authority.Server(t, "synthetic-client", fixture.mutate)
			privateKey := certificate.PrivateKey
			if fixture.mismatch {
				privateKey = authority.Key
			}
			der, err := x509.MarshalPKCS8PrivateKey(privateKey)
			if err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			publicPath, privatePath := filepath.Join(root, "client.pem"), filepath.Join(root, "private", "client.key")
			if err := os.WriteFile(publicPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}), 0600); err != nil {
				t.Fatal(err)
			}
			file, err := openSyslogTestPrivate(privatePath)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
				file.Close()
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := syslogClientCertificate(publicPath, privatePath); err == nil {
				t.Fatal("invalid client credential accepted")
			}
		})
	}
}
