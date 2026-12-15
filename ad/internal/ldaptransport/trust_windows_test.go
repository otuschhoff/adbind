package ldaptransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func processHandles() (uint32, error) {
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")
	var handles uint32
	//nolint:gosec // GetProcessHandleCount writes a DWORD synchronously to this output pointer.
	if ok, _, callErr := proc.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&handles))); ok == 0 {
		return handles, callErr
	}
	return handles, nil
}

func TestNativeMachineChainAndStrictRevocation(t *testing.T) {
	if os.Getenv("ADBIND_NATIVE_CHAIN_HANDLE_PROBE") != "1" {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		// Isolate the sequential probe from other tests and lazy scheduler-thread
		// handles; the child retains this binary's race instrumentation.
		//nolint:gosec // Re-exec only the current test binary with test-runner arguments.
		command := exec.CommandContext(ctx, executable, "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v=true", "-test.timeout=30s")
		command.Env = append(os.Environ(), "ADBIND_NATIVE_CHAIN_HANDLE_PROBE=1", "GOMAXPROCS=1")
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated native chain handle probe: %v\n%s", err, output)
		}
		if !strings.Contains(string(output), "Native certificate-chain handles before/after 50 success/failure cycles:") {
			t.Fatalf("native chain handle probe did not run its measured cycles:\n%s", output)
		}
		t.Logf("%s", output)
		return
	}
	authority := newTestAuthority(t, nil)
	certificate := authority.Server(t, "dc.example.test", nil)
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate.Leaf, authority.Certificate}, VerifiedChains: [][]*x509.Certificate{{certificate.Leaf, authority.Certificate}}}
	system, systemErr := NewTrust(Policy{})
	if systemErr != nil {
		t.Fatal(systemErr)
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
	trust, trustErr := NewTrustFromPEM(Policy{CAFile: "fixture.pem"}, authority.PEM())
	if trustErr != nil {
		t.Fatal(trustErr)
	}
	if err := trust.verify(state, "dc.example.test"); err != nil {
		t.Fatal("native machine engine rejected explicit additional root", err)
	}
	if err := trust.verify(state, "wrong.example.test"); err == nil {
		t.Fatal("hostname mismatch accepted")
	}
	strict, strictErr := NewTrustFromPEM(Policy{CAFile: "fixture.pem", Revocation: "strict"}, authority.PEM())
	if strictErr != nil {
		t.Fatal(strictErr)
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
	const (
		measuredCycles = 50
		maxHandleDrift = 16
	)
	runtime.GC()
	before, beforeErr := processHandles()
	if beforeErr != nil {
		t.Fatal(beforeErr)
	}
	for i := 0; i < measuredCycles; i++ {
		if err := trust.verify(state, "dc.example.test"); err != nil {
			t.Fatal(err)
		}
		if err := provisional.verify(state, "dc.example.test"); err == nil {
			t.Fatal("untrusted certificate changed classification")
		}
	}
	runtime.GC()
	after, err := processHandles()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Native certificate-chain handles before/after %d success/failure cycles: %d/%d", measuredCycles, before, after)
	if after > before+maxHandleDrift {
		t.Fatalf("native certificate verification leaked handles (before=%d after=%d maxDrift=%d)", before, after, maxHandleDrift)
	}
}
