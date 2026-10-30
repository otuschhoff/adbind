package ldaptransport

import (
	"crypto/tls"
	"crypto/x509"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func processHandles() (result struct{ Handles uint32 }, err error) {
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")
	if ok, _, callErr := proc.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&result.Handles))); ok == 0 {
		return result, callErr
	}
	return result, nil
}

func TestNativeMachineChainAndStrictRevocation(t *testing.T) {
	authority := newTestAuthority(t, nil)
	certificate := authority.Server(t, "dc.example.test", nil)
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate.Leaf, authority.Certificate}, VerifiedChains: [][]*x509.Certificate{{certificate.Leaf, authority.Certificate}}}
	system, err := NewTrust(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if len(system.machineRoots) == 0 {
		t.Fatal("no LocalMachine ROOT snapshot loaded")
	}
	if err := system.verify(state, "dc.example.test"); err == nil {
		t.Fatal("untrusted synthetic/current-user-only chain accepted as machine trust")
	}
	provisional := *system
	provisional.roots = system.roots.Clone()
	provisional.roots.AddCert(authority.Certificate)
	if err := provisional.verify(state, "dc.example.test"); err == nil || !strings.Contains(err.Error(), "Windows LDAP chain") {
		t.Fatalf("native exclusive machine roots relied on provisional Go/interactive trust: %v", err)
	}
	trust, err := NewTrustFromPEM(Policy{CAFile: "fixture.pem"}, authority.PEM())
	if err != nil {
		t.Fatal(err)
	}
	if err := trust.verify(state, "dc.example.test"); err != nil {
		t.Fatal("native machine engine rejected explicit additional root", err)
	}
	if err := trust.verify(state, "wrong.example.test"); err == nil {
		t.Fatal("hostname mismatch accepted")
	}
	strict, err := NewTrustFromPEM(Policy{CAFile: "fixture.pem", Revocation: "strict"}, authority.PEM())
	if err != nil {
		t.Fatal(err)
	}
	if err := strict.verify(state, "dc.example.test"); err == nil || !strings.Contains(err.Error(), "revocation") {
		t.Fatalf("strict revocation accepted missing CRL/OCSP: %v", err)
	}
	for i := 0; i < 10; i++ {
		if err := trust.verify(state, "dc.example.test"); err != nil {
			t.Fatal(err)
		}
		if err := provisional.verify(state, "dc.example.test"); err == nil {
			t.Fatal("untrusted certificate changed classification during warmup")
		}
	}
	runtime.GC()
	before, err := processHandles()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if err := trust.verify(state, "dc.example.test"); err != nil {
			t.Fatal(err)
		}
		if err := provisional.verify(state, "dc.example.test"); err == nil {
			t.Fatal("untrusted certificate changed classification")
		}
	}
	after, err := processHandles()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Native certificate-chain handles before/after 50 success/failure cycles: %d/%d", before.Handles, after.Handles)
	if after.Handles > before.Handles+2 {
		t.Fatal("native certificate verification leaked handles")
	}
}
