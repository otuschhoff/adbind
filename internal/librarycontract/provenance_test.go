package librarycontract

import (
	"archive/zip"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func moduleSource(t *testing.T, cache, module, version string) map[string][32]byte {
	t.Helper()
	archive, err := zip.OpenReader(filepath.Join(cache, "cache", "download", filepath.FromSlash(module), "@v", version+".zip"))
	if err != nil {
		t.Fatal("source comparison requires the exact prepared archive", err)
	}
	t.Cleanup(func() {
		if err := archive.Close(); err != nil {
			t.Error(err)
		}
	})
	prefix := module + "@" + version + "/"
	result := make(map[string][32]byte)
	for _, file := range archive.File {
		if !strings.HasPrefix(file.Name, prefix) {
			t.Fatal("module archive contains an unexpected prefix", file.Name)
		}
		name := strings.TrimPrefix(file.Name, prefix)
		if name != "go.mod" && !strings.HasSuffix(name, ".go") {
			continue
		}
		if _, duplicate := result[name]; duplicate {
			t.Fatal("module archive contains a duplicate source", name)
		}
		reader, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(reader)
		if err := errors.Join(readErr, reader.Close()); err != nil {
			t.Fatal(err)
		}
		result[name] = sha256.Sum256(body)
	}
	return result
}

func TestLDAPSourceEquivalence(t *testing.T) {
	if os.Getenv("ADBIND_LIBRARY_LDAP_EQUIVALENCE") != "1" {
		t.Skip("explicit L0 archive comparison; prepare both exact LDAP modules first")
	}
	output, err := exec.CommandContext(t.Context(), "go", "env", "GOMODCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	cache := strings.TrimSpace(string(output))
	fork := moduleSource(t, cache, "github.com/otuschhoff/ldap/v3", forkLDAPVersion)
	canonical := moduleSource(t, cache, "github.com/go-ldap/ldap/v3", canonicalLDAPVersion)
	if len(fork) != 44 || len(canonical) != len(fork) {
		t.Fatalf("source-equivalence inventory changed: fork=%d canonical=%d", len(fork), len(canonical))
	}
	var names []string
	for name, digest := range fork {
		if actual, exists := canonical[name]; !exists || actual != digest {
			t.Errorf("canonical source differs or is missing: %s", name)
		}
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		t.Logf("%s sha256=%x", name, fork[name])
	}
	t.Logf("canonical=%s fork=%s matched=%d Go/module files", canonicalLDAPVersion, forkLDAPVersion, len(fork))
}
