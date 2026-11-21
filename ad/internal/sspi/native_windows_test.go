package sspi

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"unsafe"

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
	if err != nil || decoded == nil || !bytes.Equal(decoded, part) {
		t.Fatal("valid native sub-buffer rejected", err)
	}
	decoded[0] ^= 1
	if decoded[0] == part[0] {
		t.Fatal("native output was not copied before scratch clearing")
	}
	unrelated := []byte("unrelated allocation")
	oversized := byteBuffer(bufferData, body)
	oversized.size++
	pastEnd := byteBuffer(bufferData, body[len(body)-1:])
	pastEnd.size++
	for _, bad := range []secBuffer{
		{size: 1},
		oversized,
		pastEnd,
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

		decoded, err := NativeString(pointer)
		if err != nil || decoded != name {
			t.Fatal("native name decoding", decoded, err)
		}
	}

	if _, err := NativeString(nil); err == nil {
		t.Fatal("absent native name accepted")
	}
	unterminated := make([]uint16, 4096)
	for index := range unterminated {
		unterminated[index] = 'A'
	}
	if _, err := NativeString(&unterminated[0]); err == nil {
		t.Fatal("unbounded native name accepted")
	}
	err := Status("initialize", 0x80090322)
	diagnostic, ok := errors.AsType[*nativeError](err)
	if err == nil || !ok || diagnostic == nil || diagnostic.status != 0x80090322 ||
		!strings.Contains(err.Error(), "stage=initialize status=0x80090322") {
		t.Fatal("native error lost bounded stage/status", err)
	}
	if Status("success", 0) != nil {
		t.Fatal("successful native operation became an error")
	}
}

func TestStatusWithOnlyUpperBitsSet(t *testing.T) {
	upperOnly := uintptr(1)
	upperOnly <<= 32
	if upperOnly == 0 {
		t.Skip("uintptr has no bits above the 32-bit status")
	}

	err := Status("synthetic", upperOnly)
	diagnostic, ok := errors.AsType[*nativeError](err)
	if !ok || diagnostic == nil || diagnostic.stage != "synthetic" || diagnostic.status != 0 {
		t.Fatalf("Status(%#x) = %v, want a typed error with a zero status field", upperOnly, err)
	}
}
