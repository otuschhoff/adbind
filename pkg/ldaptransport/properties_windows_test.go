package ldaptransport

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"unsafe"

	"github.com/otuschhoff/adbind/internal/testcert"
	"golang.org/x/sys/windows"
)

func TestNativeStoreEKUPropertiesSurviveSnapshotAndAdditionalDuplicates(t *testing.T) {
	authority := testcert.NewAuthority(t, nil)
	certificate := authority.Server(t, "dc.example.test", nil)
	context, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &authority.Certificate.Raw[0], uint32(len(authority.Certificate.Raw)))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CertFreeCertificateContext(context)
	plain, err := serializeContext(context)
	if err != nil {
		t.Fatal(err)
	}
	oid, err := windows.BytePtrFromString("1.3.6.1.5.5.7.3.2")
	if err != nil {
		t.Fatal(err)
	}
	usage := windows.CertEnhKeyUsage{Length: 1, UsageIdentifiers: &oid}
	setUsage := crypt32.NewProc("CertSetEnhancedKeyUsage")
	ok, _, callErr := setUsage.Call(uintptr(unsafe.Pointer(context)), uintptr(unsafe.Pointer(&usage)))
	if ok == 0 {
		t.Fatal(callErr)
	}
	restricted, err := serializeContext(context)
	if err != nil || bytes.Equal(plain, restricted) {
		t.Fatal("snapshot lost native EKU policy identity", err)
	}
	for _, duplicate := range []bool{false, true} {
		trust, err := NewTrust(Policy{})
		if err != nil {
			t.Fatal(err)
		}
		trust.roots.AddCert(authority.Certificate)
		trust.machineRoots = append(trust.machineRoots, authority.Certificate)
		trust.nativeRoots = append(trust.nativeRoots, restricted)
		if duplicate {
			trust.additional = append(trust.additional, authority.Certificate)
		}
		state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate.Leaf, authority.Certificate}}
		if err := trust.verify(state, "dc.example.test"); err == nil || !strings.Contains(err.Error(), "Windows LDAP chain") {
			t.Fatalf("machine root EKU restriction lost (additional duplicate=%v): %v", duplicate, err)
		}
	}
	for _, serialized := range [][]byte{plain, restricted} {
		trust, err := NewTrustFromPEM(Policy{CAFile: "synthetic.pem"}, authority.PEM())
		if err != nil {
			t.Fatal(err)
		}
		trust.machineIntermediates = append(trust.machineIntermediates, authority.Certificate)
		trust.nativeIntermediates = append(trust.nativeIntermediates, serialized)
		state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate.Leaf, authority.Certificate}}
		err = trust.verify(state, "dc.example.test")
		if (err == nil) != bytes.Equal(serialized, plain) {
			t.Fatalf("explicit root from machine CA store lost additive trust/EKU policy: %v", err)
		}
	}
}
