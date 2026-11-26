package ldapcert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func options(t *testing.T) Options {
	t.Helper()
	return Options{Directory: filepath.Join(t.TempDir(), "private"), Hostname: "host.example.test", Now: time.Now().UTC().Truncate(time.Second)}
}

func TestGeneratedCertificatePersistsAndHasExplicitTrust(t *testing.T) {
	opts := options(t)
	first, err := Provision(opts)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Provision(opts)
	if err != nil || first.Fingerprint != second.Fingerprint || !bytes.Equal(first.PublicPEM, second.PublicPEM) {
		t.Fatal("certificate did not persist across restarts", err)
	}
	leaf := first.Certificate.Leaf
	if !first.Generated || first.RenewalDue || leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 || leaf.IsCA || !leaf.NotAfter.Equal(opts.Now.Add(90*24*time.Hour)) {
		t.Fatal("generated certificate policy")
	}
	key, ok := first.Certificate.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || key.Curve.Params().BitSize != 256 {
		t.Fatal("generated key is not P-256")
	}
	for _, name := range []string{"localhost", "host.example.test", "127.0.0.1", "::1"} {
		if verifyErr := leaf.VerifyHostname(name); verifyErr != nil {
			t.Fatal("missing local SAN", name, verifyErr)
		}
	}
	if _, untrustedErr := leaf.Verify(x509.VerifyOptions{DNSName: "localhost", Roots: x509.NewCertPool(), CurrentTime: opts.Now}); untrustedErr == nil {
		t.Fatal("self-signed certificate became globally trusted")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(first.PublicPEM) {
		t.Fatal("public certificate unavailable for explicit trust")
	}
	if _, trustedErr := leaf.Verify(x509.VerifyOptions{DNSName: "localhost", Roots: roots, CurrentTime: opts.Now}); trustedErr != nil {
		t.Fatal("explicit certificate trust failed", trustedErr)
	}
	private, err := readPrivate(first.Path)
	if err != nil {
		t.Fatal("retained key permissions", err)
	}
	clear(private)
}

func TestRetainedCertificateExpiryRequiresExplicitRenewal(t *testing.T) {
	opts := options(t)
	original, err := Provision(opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.Now = opts.Now.Add(80 * 24 * time.Hour)
	warn, err := Provision(opts)
	if err != nil || !warn.RenewalDue || warn.Fingerprint != original.Fingerprint {
		t.Fatal("14-day warning threshold", err)
	}
	opts.Now = opts.Now.Add(11 * 24 * time.Hour)
	if _, expiredErr := Provision(opts); expiredErr == nil {
		t.Fatal("expired retained certificate silently regenerated")
	}
	bodyBefore, err := readPrivate(original.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(bodyBefore)
	if _, repeatedExpiredErr := Provision(opts); repeatedExpiredErr == nil {
		t.Fatal("expired certificate accepted")
	}
	bodyAfter, err := readPrivate(original.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(bodyAfter)
	if !bytes.Equal(bodyBefore, bodyAfter) {
		t.Fatal("expiry failure changed private state")
	}
	opts.Renew = true
	renewed, err := Provision(opts)
	if err != nil || renewed.Fingerprint == original.Fingerprint || renewed.RenewalDue {
		t.Fatal("explicit renewal did not replace identity", err)
	}
	opts.Renew = false
	retained, err := Provision(opts)
	if err != nil || retained.Fingerprint != renewed.Fingerprint {
		t.Fatal("renewal did not persist", err)
	}
}

func TestConfiguredPairWinsAndInvalidPairNeverFallsBack(t *testing.T) {
	opts := options(t)
	original, err := Provision(opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.CertificateFile, opts.KeyFile = original.Path, original.Path
	opts.Directory = ""
	loaded, err := Provision(opts)
	if err != nil || loaded.Generated || loaded.Fingerprint != original.Fingerprint {
		t.Fatal("configured pair precedence", err)
	}
	for _, invalid := range []Options{
		{CertificateFile: original.Path},
		{KeyFile: original.Path},
		{CertificateFile: original.Path, KeyFile: filepath.Join(t.TempDir(), "missing")},
		{CertificateFile: original.Path, KeyFile: original.Path, Renew: true},
	} {
		if _, err := Provision(invalid); err == nil {
			t.Fatal("invalid configured pair replaced with generated identity")
		}
	}
}

func TestCertificateStateRejectsBadFilesAndHostnames(t *testing.T) {
	for _, hostname := range []string{"../host", "*.example.test", "bad name", "bad-.test", "host@realm"} {
		opts := options(t)
		opts.Hostname = hostname
		if _, err := Provision(opts); err == nil {
			t.Fatal("invalid local hostname accepted")
		}
	}
	if _, err := Provision(Options{Directory: "relative"}); err == nil {
		t.Fatal("relative private directory accepted")
	}
	opts := options(t)
	if err := privateDirectory(opts.Directory); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(opts.Directory, "ldap-server.pem")
	file, err := privateFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, writeErr := file.Write([]byte("invalid retained key")); writeErr != nil {
		t.Error(writeErr)
	}
	if closeErr := file.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if _, err := Provision(opts); err == nil {
		t.Fatal("corrupt retained certificate silently replaced")
	}
	if _, err := privateFile(path, true); !errors.Is(err, os.ErrExist) {
		t.Fatal("private creation was not exclusive", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	opts = options(t)
	root, openErr := os.OpenRoot(filepath.Dir(opts.Directory))
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(func() {
		if closeErr := root.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if mkdirErr := root.Mkdir(filepath.Base(opts.Directory), 0o755); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	if _, provisionErr := Provision(opts); provisionErr == nil {
		t.Fatal("permissive directory accepted")
	}
}

func TestExpiredCertificateCannotBeServedAfterStartup(t *testing.T) {
	opts := options(t)
	material, err := Provision(opts)
	if err != nil {
		t.Fatal(err)
	}
	material.Certificate.Leaf.NotAfter = time.Now().Add(-time.Second)
	if _, err := material.TLSConfig().GetCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("running server could select an expired certificate")
	}
}

func TestRetainedSANChangesRequireExplicitRenewal(t *testing.T) {
	opts := options(t)
	first, err := Provision(opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.Hostname = "changed.example.test"
	if _, hostnameErr := Provision(opts); hostnameErr == nil {
		t.Fatal("changed hostname silently retained unusable certificate")
	}
	opts.Renew = true
	second, err := Provision(opts)
	if err != nil || second.Fingerprint == first.Fingerprint {
		t.Fatal("explicit hostname renewal failed", err)
	}
	opts.Renew = false
	opts.LoopbackAddresses = []netip.Addr{netip.MustParseAddr("127.0.0.2")}
	if _, addressErr := Provision(opts); addressErr == nil {
		t.Fatal("new loopback address silently lacked certificate SAN")
	}
	opts.Renew = true
	third, err := Provision(opts)
	if err != nil || third.Certificate.Leaf.VerifyHostname("127.0.0.2") != nil {
		t.Fatal("explicit additional-loopback renewal failed", err)
	}
	opts.Renew = false
	if _, err := Provision(opts); err != nil {
		t.Fatal("renewed SAN identity did not persist", err)
	}
	opts.LoopbackAddresses = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	if _, err := Provision(opts); err == nil {
		t.Fatal("retained identity bypassed local SAN policy validation")
	}
}
