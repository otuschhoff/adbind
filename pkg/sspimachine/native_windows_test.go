package sspimachine

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"unsafe"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"golang.org/x/sys/windows"
)

func TestSSPINativeABILayouts(t *testing.T) {
	pointer := unsafe.Sizeof(uintptr(0))
	for _, test := range []struct {
		name             string
		actual, expected uintptr
	}{
		{"SecHandle", unsafe.Sizeof(secHandle{}), 2 * pointer},
		{"SecBuffer", unsafe.Sizeof(secBuffer{}), 8 + pointer},
		{"SecBufferDesc", unsafe.Sizeof(secDescriptor{}), 8 + pointer},
		{"TimeStamp", unsafe.Sizeof(timestamp{}), 8},
		{"ContextSizes", unsafe.Sizeof(contextSizes{}), 16},
		{"NativeNames", unsafe.Sizeof(nativeNames{}), 2 * pointer},
		{"PackageInfo", unsafe.Sizeof(packageInfo{}), (12+pointer-1)/pointer*pointer + 2*pointer},
		{"Lifespan", unsafe.Sizeof(contextLifespan{}), 16},
		{"KeyInfo", unsafe.Sizeof(keyInfo{}), (2*pointer + 12 + pointer - 1) / pointer * pointer},
		{"PrimaryDomain", unsafe.Sizeof(primaryDomain{}), 24 + 3*pointer},
		{"SecBufferPointer", unsafe.Offsetof(secBuffer{}.data), 8},
		{"DescriptorPointer", unsafe.Offsetof(secDescriptor{}.buffers), 8},
	} {
		if test.actual != test.expected {
			t.Fatalf("%s ABI mismatch: got %d expected %d", test.name, test.actual, test.expected)
		}
	}
}

func TestSSPINativeOutputBuffersAreBoundedAndCopied(t *testing.T) {
	body := []byte("synthetic owned buffer")
	part := body[3:8]
	decoded, err := bufferBytes(byteBuffer(bufferData, part), body)
	if err != nil || !bytes.Equal(decoded, part) {
		t.Fatal("valid native sub-buffer rejected", err)
	}
	decoded[0] ^= 1
	if decoded[0] == part[0] {
		t.Fatal("native output was not copied before scratch clearing")
	}
	unrelated := []byte("unrelated allocation")
	for _, bad := range []secBuffer{
		{size: 1},
		{size: uint32(len(body) + 1), data: unsafe.Pointer(&body[0])},
		{size: 2, data: unsafe.Pointer(&body[len(body)-1])},
		byteBuffer(bufferData, unrelated),
	} {
		if _, err := bufferBytes(bad, body); err == nil {
			t.Fatal("unowned native output was accepted", bad.size)
		}
	}
}

func TestSSPINativeNamesAndDiagnosticsAreBounded(t *testing.T) {
	for _, name := range []string{"HOST$@EXAMPLE.TEST", "EXAMPLE\\HOST$", "ldap/dc.example.test"} {
		pointer, err := windows.UTF16PtrFromString(name)
		if err != nil {
			t.Fatal(err)
		}

		decoded, err := nativeString(pointer)
		if err != nil || decoded != name {
			t.Fatal("native name decoding", decoded, err)
		}
	}
	if _, err := nativeString(nil); err == nil {
		t.Fatal("absent native name accepted")
	}
	unterminated := make([]uint16, 4096)
	for index := range unterminated {
		unterminated[index] = 'A'
	}
	if _, err := nativeString(&unterminated[0]); err == nil {
		t.Fatal("unbounded native name accepted")
	}
	err := nativeStatus("initialize", 0x80090322)
	var diagnostic *nativeError
	if !errors.As(err, &diagnostic) || diagnostic.status != 0x80090322 ||
		!strings.Contains(err.Error(), "stage=initialize status=0x80090322") {
		t.Fatal("native error lost bounded stage/status", err)
	}
	if nativeStatus("success", 0) != nil {
		t.Fatal("successful native operation became an error")
	}
}

func TestSSPINativeProviderRejectsOrdinaryProcessBeforeCredentials(t *testing.T) {
	opts := Options{Domain: "example.test", DC: "dc.example.test", Protection: "gss_seal",
		ServiceName: "adbind-w19-offline-test"}
	sid, err := windowsplatform.ServiceSID(opts.ServiceName)
	if err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if user.User.Sid.String() == sid {
		t.Skip("ordinary-process negative fixture cannot run under its reserved virtual account")
	}
	owner, _, err := (nativeProvider{}).acquire(t.Context(), opts)
	if owner != nil || err == nil || !strings.Contains(err.Error(), "actual virtual service account") {
		t.Fatal("ordinary process reached SSPI acquisition", err)
	}
}
