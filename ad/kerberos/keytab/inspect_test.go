package keytab

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	vendor "github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestInspect(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission fixture")
	}
	fixture := vendor.New()
	if err := fixture.AddEntry("WEBHOST$", "EXAMPLE.TEST", []byte("synthetic-fixture-only"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	defer clear(fixture.Entries[0].Key.KeyValue)
	body, err := fixture.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	path := filepath.Join(t.TempDir(), "keytab")
	if writeErr := os.WriteFile(path, body, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	metadata, err := Inspect(path)
	if err != nil || len(metadata) != 1 || metadata[0].KeyLength != 32 || metadata[0].Enctype != 18 {
		t.Fatal("metadata inspection failed", metadata, err)
	}
	selection, err := SelectPrincipal(metadata, "", "webhost", "example.test")
	if err != nil || selection.Principal != "WEBHOST$@EXAMPLE.TEST" {
		t.Fatal("inspected metadata cannot select principal", selection, err)
	}
	metadata[0].Components[0] = "OTHER$"
	again, err := Inspect(path)
	if err != nil || again[0].Components[0] != "WEBHOST$" {
		t.Fatal("metadata aliases later inspection", again, err)
	}
	if chmodErr := os.Chmod(path, 0o644); chmodErr != nil { //nolint:gosec // Synthetic keytab must be readable by others to test rejection.
		t.Fatal(chmodErr)
	}
	if rejected, inspectErr := Inspect(path); inspectErr == nil || rejected != nil {
		t.Fatal("inspection accepted a world-readable keytab", rejected, inspectErr)
	}
}

func TestInspectAccountPrincipals(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission fixture")
	}
	fixture := vendor.New()
	if err := fixture.AddEntry("WEBHOST$", "EXAMPLE.TEST", []byte("synthetic-fixture-only"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	if err := fixture.AddEntry("HTTP/webhost.example.test", "EXAMPLE.TEST", []byte("synthetic-fixture-only"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	for i := range fixture.Entries {
		defer clear(fixture.Entries[i].Key.KeyValue)
	}
	body, err := fixture.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	path := filepath.Join(t.TempDir(), "keytab")
	if writeErr := os.WriteFile(path, body, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	principals, count, err := InspectAccountPrincipals(path, "example.test")
	if err != nil || count != 2 || len(principals) != 1 || principals[0] != "WEBHOST$@EXAMPLE.TEST" {
		t.Fatalf("InspectAccountPrincipals = (%v, %d, %v)", principals, count, err)
	}
	if _, missingCount, missingErr := InspectAccountPrincipals(filepath.Join(t.TempDir(), "missing.keytab"), "EXAMPLE.TEST"); missingErr == nil || missingCount != 0 {
		t.Fatalf("expected missing keytab error with 0 count, got (%d, %v)", missingCount, missingErr)
	}
	if _, otherCount, otherErr := InspectAccountPrincipals(path, "OTHER.TEST"); otherErr == nil || otherCount != 2 {
		t.Fatalf("expected realm mismatch error with count=2, got (%d, %v)", otherCount, otherErr)
	}
}
