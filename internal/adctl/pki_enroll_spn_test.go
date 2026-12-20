package adctl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pki"
)

func writeTestSelfSignedCert(t *testing.T, path string, dnsNames []string, notBefore, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
}

func TestCertNeedsRenewalOrSANChange(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	certPath := filepath.Join(dir, "server.crt")

	// Missing cert -> must enroll
	if needs, _ := certNeedsRenewalOrSANChange(certPath, []string{"app01.corp.example.com"}, 30*24*time.Hour, now); !needs {
		t.Fatal("expected missing cert to require enrollment")
	}

	// Valid cert with 60 days left and matching SANs -> skip
	writeTestSelfSignedCert(t, certPath,
		[]string{"app01.corp.example.com", "gitlab.corp.example.com"},
		now.Add(-24*time.Hour),
		now.Add(60*24*time.Hour),
	)
	if needs, reason := certNeedsRenewalOrSANChange(certPath, []string{"gitlab.corp.example.com", "app01.corp.example.com"}, 30*24*time.Hour, now); needs {
		t.Fatalf("expected valid cert with matching SANs to skip, got needs=true (%s)", reason)
	}

	// SAN drift (admin added a new SPN) -> must re-enroll
	if needs, _ := certNeedsRenewalOrSANChange(certPath, []string{"app01.corp.example.com", "gitlab.corp.example.com", "newalias.corp.example.com"}, 30*24*time.Hour, now); !needs {
		t.Fatal("expected SAN drift to trigger re-enrollment")
	}

	// Within renew-before window -> must renew
	if needs, _ := certNeedsRenewalOrSANChange(certPath, []string{"app01.corp.example.com", "gitlab.corp.example.com"}, 90*24*time.Hour, now); !needs {
		t.Fatal("expected cert within renew-before window to trigger renewal")
	}
}

func TestWaitForPendingIssuance(t *testing.T) {
	t.Parallel()

	calls := 0
	res, err := waitForPendingIssuance(context.Background(), 42, 5*time.Millisecond, 500*time.Millisecond,
		func(_ context.Context, reqID uint32) (pki.EnrollResult, error) {
			calls++
			if reqID != 42 {
				t.Errorf("unexpected reqID %d", reqID)
			}
			if calls < 3 {
				return pki.EnrollResult{RequestID: 42, Disposition: pki.CRDispUnderSubmission}, nil
			}
			return pki.EnrollResult{RequestID: 42, Disposition: pki.CRDispIssued, EncodedCert: []byte{0x30, 0x00}}, nil
		},
	)
	if err != nil {
		t.Fatalf("waitForPendingIssuance failed: %v", err)
	}
	if res.Disposition != pki.CRDispIssued || calls != 3 {
		t.Fatalf("got disp=%d calls=%d, want Issued after 3 calls", res.Disposition, calls)
	}

	// Timeout case
	_, err = waitForPendingIssuance(context.Background(), 43, 5*time.Millisecond, 15*time.Millisecond,
		func(_ context.Context, _ uint32) (pki.EnrollResult, error) {
			return pki.EnrollResult{RequestID: 43, Disposition: pki.CRDispUnderSubmission}, nil
		},
	)
	if err == nil {
		t.Fatal("expected timeout error when request stays pending")
	}
}

func TestPendingStateRoundTrip(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	statePath := pendingStateFilePath(filepath.Join(dir, "server.crt"))
	want := pendingEnrollState{
		RequestID: 777,
		Template:  "CORP-Linux-SPN-TLS",
		CN:        "app01.corp.example.com",
		DNSNames:  []string{"app01.corp.example.com", "gitlab.corp.example.com"},
	}
	if err := savePendingState(statePath, want); err != nil {
		t.Fatalf("savePendingState: %v", err)
	}
	got, ok := loadPendingState(statePath)
	if !ok {
		t.Fatal("loadPendingState returned ok=false")
	}
	if got.RequestID != want.RequestID || got.Template != want.Template || got.CN != want.CN || len(got.DNSNames) != 2 {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
