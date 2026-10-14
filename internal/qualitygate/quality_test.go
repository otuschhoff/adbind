//go:build linux

package qualitygate

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMaintainedQualityGateControls(t *testing.T) {
	makefile, err := os.ReadFile(filepath.Join("..", "..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	goRoot, err := exec.CommandContext(t.Context(), "go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	goBinary := filepath.Join(strings.TrimSpace(string(goRoot)), "bin", "go")
	for _, test := range []struct {
		name, target, diagnostic string
	}{
		{"clean", "quality", ""},
		{"format", "format", "Unformatted maintained Go files"},
		{"format-syntax", "format", "expected"},
		{"tidy", "tidy", "diff current/go.mod"},
		{"missing", "lint", "Missing pinned Staticcheck"},
		{"version", "lint", "Wrong Staticcheck version"},
		{"version-status", "lint", "Wrong Staticcheck version"},
		{"lint", "lint", "synthetic analyzer failure"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(path, body string, mode os.FileMode) {
				t.Helper()
				full := filepath.Join(root, path)
				if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(body), mode); err != nil {
					t.Fatal(err)
				}
			}
			write("Makefile", string(makefile), 0600)
			for _, directory := range []string{"pkg", "cmd", "internal", "tools"} {
				if err := os.Mkdir(filepath.Join(root, directory), 0700); err != nil {
					t.Fatal(err)
				}
			}
			body := "package fixture\n"
			module := "module example.test/qualityfixture\n\ngo 1.26.0\n"
			if test.name == "tidy" {
				body += "\nimport _ \"github.com/spf13/pflag\"\n"
				module += "\nrequire github.com/spf13/pflag v1.0.6 // indirect\n"
				sum, err := os.ReadFile(filepath.Join("..", "..", "go.sum"))
				if err != nil {
					t.Fatal(err)
				}
				write("go.sum", string(sum), 0600)
			}
			write("go.mod", module, 0600)
			write("pkg/fixture/fixture.go", body, 0600)
			windows := "//go:build windows\n\npackage fixture\n"
			if test.name == "format" {
				windows += "\nfunc example(){println(\"drift\")}\n"
			} else if test.name == "format-syntax" {
				windows += "\nfunc ("
			}
			write("internal/fixture_windows.go", windows, 0600)
			if test.name != "missing" {
				version := "staticcheck 2026.2.2 (0.8.2)"
				if test.name == "version" {
					version = "staticcheck unpinned"
				}
				versionStatus := "0"
				if test.name == "version-status" {
					versionStatus = "7"
				}
				script := "#!/bin/sh\nif [ \"$1\" = '-version' ]; then printf '%s\\n' '" + version + "'; exit " + versionStatus + "; fi\n" +
					"test \"$GOPROXY\" = off || exit 90\n" +
					"test \"$*\" = '-checks=SA* ./pkg/... ./cmd/... ./internal/...' || exit 91\n"
				if test.name == "lint" {
					script += "echo 'synthetic analyzer failure' >&2\nexit 7\n"
				}
				write("tools/staticcheck", script, 0700)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "make", "--no-print-directory", test.target,
				"TOOLS_DIR="+filepath.Join(root, "tools"),
				"GO=env -u GOROOT GOTOOLCHAIN=local "+goBinary)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "GOPROXY=off")
			output, err := cmd.CombinedOutput()
			if test.diagnostic == "" {
				if err != nil {
					t.Fatalf("clean gate failed: %v\n%s", err, output)
				}
			} else if err == nil || !strings.Contains(string(output), test.diagnostic) {
				t.Fatalf("gate did not reject %s: %v\n%s", test.name, err, output)
			}
			after, err := os.ReadFile(filepath.Join(root, "internal", "fixture_windows.go"))
			if err != nil || !bytes.Equal(after, []byte(windows)) {
				t.Fatal("formatter check modified source", err)
			}
			after, err = os.ReadFile(filepath.Join(root, "go.mod"))
			if err != nil || !bytes.Equal(after, []byte(module)) {
				t.Fatal("tidy check modified the module", err)
			}
		})
	}
}
