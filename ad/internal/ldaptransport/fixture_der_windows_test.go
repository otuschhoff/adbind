package ldaptransport

import (
	"bytes"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func nativeEKUFixture(t *testing.T, der []byte) ([]byte, []byte) {
	t.Helper()
	context, err := createCertificateContext(windows.X509_ASN_ENCODING, der)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if freeErr := windows.CertFreeCertificateContext(context); freeErr != nil {
			t.Errorf("release test certificate context: %v", freeErr)
		}
	})
	plain, err := serializeContext(context)
	if err != nil {
		t.Fatal(err)
	}
	oid, err := windows.BytePtrFromString("1.3.6.1.5.5.7.3.2")
	if err != nil {
		t.Fatal(err)
	}
	usage := windows.CertEnhKeyUsage{Length: 1, UsageIdentifiers: &oid}
	setUsage := windows.NewLazySystemDLL("crypt32.dll").NewProc("CertSetEnhancedKeyUsage")
	//nolint:gosec // Crypt32 reads the usage and its OID synchronously from the supplied SDK structure.
	ok, _, callErr := setUsage.Call(uintptr(unsafe.Pointer(context)), uintptr(unsafe.Pointer(&usage)))
	if ok == 0 {
		t.Fatal(callErr)
	}
	restricted, err := serializeContext(context)
	if err != nil || bytes.Equal(plain, restricted) {
		t.Fatal("snapshot lost native EKU policy identity", err)
	}
	return plain, restricted
}
