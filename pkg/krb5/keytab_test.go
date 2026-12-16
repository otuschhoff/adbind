//go:build !windows

package krb5

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestLoadClientKeytabAndErase(t *testing.T) {
	t.Parallel()

	fixture := keytab.New()
	if err := fixture.AddEntry(
		"WEBHOST$", "EXAMPLE.TEST", []byte("synthetic-fixture-only"), time.Unix(1, 0), 1, 18,
	); err != nil {
		t.Fatal(err)
	}
	defer eraseClientKeytab(fixture)
	body, err := fixture.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)

	path := filepath.Join(t.TempDir(), "keytab")
	if writeErr := os.WriteFile(path, body, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	loaded, err := loadClientKeytab(path)
	if err != nil {
		t.Fatal(err)
	}
	defer eraseClientKeytab(loaded)
	if len(loaded.Entries) != 1 || !bytes.Equal(loaded.Entries[0].Key.KeyValue, fixture.Entries[0].Key.KeyValue) {
		t.Fatal("loaded key differs from synthetic fixture")
	}
	retained := loaded.Entries[0].Key.KeyValue
	eraseClientKeytab(loaded)
	if loaded.Entries[0].Key.KeyValue != nil || !bytes.Equal(retained, make([]byte, len(retained))) {
		t.Fatal("keytab cleanup left key material behind")
	}
	eraseClientKeytab(nil)
}

func TestLoadClientKeytabRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		body []byte
	}{
		{name: "unknown version", body: []byte{5, 3}},
		{name: "truncated entry", body: []byte{5, 2, 0, 0, 0, 100}},
		{name: "oversized file", body: make([]byte, clientKeytabMaxBytes+1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "keytab")
			if err := os.WriteFile(path, tt.body, 0o600); err != nil {
				t.Fatal(err)
			}
			if kt, err := loadClientKeytab(path); err == nil || kt != nil {
				t.Fatal("invalid keytab was not rejected")
			}
		})
	}
	_, err := clientKeytabDigest(filepath.Join(t.TempDir(), "missing"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("keytab fingerprint did not preserve the missing-file error: %v", err)
	}
}
