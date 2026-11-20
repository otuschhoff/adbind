package keytab

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	vendor "github.com/otuschhoff/gokrb5/v8/keytab"
)

func TestInspect(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission fixture")
	}
	fixture := vendor.New()
	if err := fixture.AddEntry("WEBHOST$", "EXAMPLE.TEST", "synthetic-fixture-only", time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	defer clear(fixture.Entries[0].Key.KeyValue)
	body, err := fixture.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	path := filepath.Join(t.TempDir(), "keytab")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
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
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if metadata, err := Inspect(path); err == nil || metadata != nil {
		t.Fatal("inspection accepted public keys", metadata, err)
	}
}
