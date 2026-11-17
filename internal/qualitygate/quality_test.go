//go:build linux

package qualitygate

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestMaintainedGolangciConfiguration(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", ".golangci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var configuration struct {
		Version string
		Run     struct {
			Tests   bool
			Modules string `yaml:"modules-download-mode"`
		}
		Linters struct {
			Default    string
			Enable     []string
			Exclusions map[string][]any
			Settings   struct {
				Staticcheck struct{ Checks []string }
				Nolintlint  struct {
					Explanation bool `yaml:"require-explanation"`
					Specific    bool `yaml:"require-specific"`
				}
			}
		}
		Issues map[string]any
	}
	if err := yaml.Unmarshal(body, &configuration); err != nil {
		t.Fatal(err)
	}
	want := []string{"bidichk", "bodyclose", "copyloopvar", "durationcheck", "govet",
		"ineffassign", "nilerr", "nilnesserr", "nolintlint", "staticcheck"}
	if configuration.Version != "2" || !configuration.Run.Tests || configuration.Run.Modules != "readonly" ||
		configuration.Linters.Default != "none" || !slices.Equal(configuration.Linters.Enable, want) ||
		!slices.Equal(configuration.Linters.Settings.Staticcheck.Checks, []string{"SA*"}) ||
		!configuration.Linters.Settings.Nolintlint.Explanation || !configuration.Linters.Settings.Nolintlint.Specific {
		t.Fatal("maintained correctness lint configuration or test coverage weakened")
	}
	for name, exclusions := range configuration.Linters.Exclusions {
		if name != "presets" || len(exclusions) != 0 {
			t.Fatal("whole-file, preset or diagnostic exclusions are not an accepted lint baseline", name)
		}
	}
	if _, explicit := configuration.Linters.Exclusions["presets"]; !explicit || len(configuration.Issues) != 2 {
		t.Fatal("explicit exclusion and full-diagnostic reporting policy must not fall back to tool defaults")
	}
	for name, value := range configuration.Issues {
		if (name != "max-issues-per-linter" && name != "max-same-issues") || value != 0 {
			t.Fatal("lint must report all selected diagnostics, not just new or truncated issues", name)
		}
	}
}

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
		{"golangci-missing", "golangci", "Missing pinned golangci-lint"},
		{"golangci-version", "golangci", "Wrong golangci-lint report/plugin version"},
		{"golangci-version-status", "golangci", "Wrong golangci-lint report/plugin version"},
		{"golangci-failure", "golangci", "synthetic golangci failure"},
		{"sdk-format", "sdk-format", "Unformatted SDK Go files"},
		{"sdk-format-syntax", "sdk-format", "expected"},
		{"sdk-tidy", "sdk-tidy", "diff current/go.mod"},
		{"sdk-lint", "sdk-lint", "synthetic analyzer failure"},
		{"sdk-golangci", "sdk-golangci", "synthetic golangci failure"},
		{"sdk-missing", "sdk-lint", "Missing pinned Staticcheck"},
		{"sdk-version", "sdk-lint", "Wrong Staticcheck version"},
		{"sdk-version-status", "sdk-lint", "Wrong Staticcheck version"},
		{"sdk-golangci-missing", "sdk-golangci", "Missing pinned golangci-lint"},
		{"sdk-golangci-version", "sdk-golangci", "Wrong golangci-lint report/plugin version"},
		{"sdk-golangci-version-status", "sdk-golangci", "Wrong golangci-lint report/plugin version"},
		{"dns-consumer-clean", "sdk-dns-consumer-check", ""},
		{"combined-consumer-clean", "sdk-combined-consumer-check", ""},
		{"dns-consumer-format", "sdk-dns-consumer-check", "Unformatted DNS consumer Go files"},
		{"dns-consumer-format-syntax", "sdk-dns-consumer-check", "expected"},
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
			write(".golangci.yml", "version: \"2\"\n", 0600)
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
			sdkModule, sdkBody := "module example.test/sdkfixture\n\ngo 1.26.0\n", "package sdkfixture\n"
			if test.name == "sdk-tidy" {
				sdkModule += "\nrequire github.com/spf13/pflag v1.0.6 // indirect\n"
				sdkBody += "\nimport _ \"github.com/spf13/pflag\"\n"
				sum, err := os.ReadFile(filepath.Join("..", "..", "go.sum"))
				if err != nil {
					t.Fatal(err)
				}
				write("ad/go.sum", string(sum), 0600)
			}
			write("ad/go.mod", sdkModule, 0600)
			write("ad/fixture.go", sdkBody, 0600)
			consumerBody := "package consumerfixture\n"
			switch test.name {
			case "dns-consumer-format":
				consumerBody += "\nfunc example(){println(\"drift\")}\n"
			case "dns-consumer-format-syntax":
				consumerBody += "\nfunc (\n"
			}
			write("integration/library-consumers/ad-dns/go.mod", "module example.test/dnsconsumerfixture\n\ngo 1.26.0\n", 0600)
			write("integration/library-consumers/ad-dns/fixture.go", consumerBody, 0600)
			write("integration/library-consumers/combined/go.mod", "module example.test/combinedfixture\n\ngo 1.26.0\n", 0600)
			write("integration/library-consumers/combined/fixture.go", "package combinedfixture\n", 0600)
			windows := "//go:build windows\n\npackage fixture\n"
			if test.name == "format" {
				windows += "\nfunc example(){println(\"drift\")}\n"
			} else if test.name == "format-syntax" {
				windows += "\nfunc ("
			}
			write("internal/fixture_windows.go", windows, 0600)
			sdkWindows := "//go:build windows\n\npackage sdkfixture\n"
			switch test.name {
			case "sdk-format":
				sdkWindows += "\nfunc example(){println(\"drift\")}\n"
			case "sdk-format-syntax":
				sdkWindows += "\nfunc ("
			}
			write("ad/fixture_windows.go", sdkWindows, 0600)
			if test.name != "missing" && test.name != "sdk-missing" {
				version := "staticcheck 2026.2.2 (0.8.2)"
				if test.name == "version" || test.name == "sdk-version" {
					version = "staticcheck unpinned"
				}
				versionStatus := "0"
				if test.name == "version-status" || test.name == "sdk-version-status" {
					versionStatus = "7"
				}
				script := "#!/bin/sh\nif [ \"$1\" = '-version' ]; then printf '%s\\n' '" + version + "'; exit " + versionStatus + "; fi\n" +
					"test \"$GOPROXY\" = off || exit 90\n" +
					"case \"$*\" in '-checks=SA* ./pkg/... ./cmd/... ./internal/...') ;; '-checks=SA* ./...') test \"$GOWORK\" = off || exit 92;; *) exit 91;; esac\n"
				if test.name == "lint" || test.name == "sdk-lint" {
					script += "echo 'synthetic analyzer failure' >&2\nexit 7\n"
				}
				write("tools/staticcheck", script, 0700)
			}
			if test.name != "golangci-missing" && test.name != "sdk-golangci-missing" {
				version, status := "v2.15.0-custom-gcl-7vhtuVVIxvxUNrZA1Pg5wgaJ2bZLaolk3TiBJoWQ", "0"
				if test.name == "golangci-version" || test.name == "sdk-golangci-version" {
					version = "unpinned"
				}
				if test.name == "golangci-version-status" || test.name == "sdk-golangci-version-status" {
					status = "7"
				}
				script := "#!/bin/sh\nif [ \"$*\" = 'version --short' ]; then echo '" + version + "'; exit " + status + "; fi\n" +
					"test \"$GOPROXY\" = off || exit 90\n" +
					"case \"$*\" in 'run --config=.golangci.yml ./pkg/... ./cmd/... ./internal/...') ;; 'run --config=../.golangci.yml ./...'|'run --config=../../../.golangci.yml ./...') test \"$GOWORK\" = off || exit 92;; *) exit 91;; esac\n"
				if test.name == "golangci-failure" || test.name == "sdk-golangci" {
					script += "echo 'synthetic golangci failure' >&2\nexit 7\n"
				}
				write("tools/golangci-lint-report", script, 0700)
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
			after, err = os.ReadFile(filepath.Join(root, "ad", "go.mod"))
			if err != nil || !bytes.Equal(after, []byte(sdkModule)) {
				t.Fatal("tidy check modified the SDK module", err)
			}
			after, err = os.ReadFile(filepath.Join(root, "ad", "fixture_windows.go"))
			if err != nil || !bytes.Equal(after, []byte(sdkWindows)) {
				t.Fatal("formatter check modified SDK source", err)
			}
		})
	}
}
