package keytabfile

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestLoadAndErase(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission fixture; Windows ACL validation is platform-specific")
	}
	fixture := keytab.New()
	if err := fixture.AddEntry("WEBHOST$", "EXAMPLE.TEST", []byte("synthetic-fixture-only"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	defer Erase(fixture)
	encoded, err := fixture.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	path := filepath.Join(t.TempDir(), "keytab")
	if writeErr := os.WriteFile(path, encoded, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Entries) != 1 || !bytes.Equal(loaded.Entries[0].Key.KeyValue, fixture.Entries[0].Key.KeyValue) {
		t.Fatal("loaded keys differ from fixture")
	}
	metadata := Metadata(loaded)
	metadata[0].Components[0] = "OTHER$"
	if loaded.Entries[0].Principal.Components[0] != "WEBHOST$" || Metadata(nil) != nil {
		t.Fatal("metadata aliases keytab")
	}
	retained := loaded.Entries[0].Key.KeyValue
	Erase(loaded)
	if loaded.Entries[0].Key.KeyValue != nil || !bytes.Equal(retained, make([]byte, len(retained))) {
		t.Fatal("erase retained key material")
	}
	Erase(nil)
}

func TestLoadRejectsMalformedAndUnbounded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission fixture")
	}
	path := filepath.Join(t.TempDir(), "keytab")
	for _, body := range [][]byte{nil, {5}, {5, 3}, {5, 2, 0, 0, 0, 100}, make([]byte, MaxBytes+1)} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := Load(path); err == nil || got != nil {
			t.Fatal("invalid keytab accepted", len(body), err)
		}
	}
}
