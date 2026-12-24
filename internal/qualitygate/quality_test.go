//go:build linux

package qualitygate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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
	approved := approvedBlockingPolicy(t)
	if err := validateBlockingPolicy(body, approved); err != nil {
		t.Fatal(err)
	}
}

func approvedBlockingPolicy(t *testing.T) map[string]any {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "blocking-policy.yml"))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := decodeBlockingPolicy(body)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func decodeBlockingPolicy(body []byte) (map[string]any, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(body))
	var policy map[string]any
	if err := decoder.Decode(&policy); err != nil {
		return nil, fmt.Errorf("decode blocking policy: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("decode trailing blocking policy: %w", err)
		}
		return nil, fmt.Errorf("blocking policy must contain exactly one YAML document")
	}
	run, ok := policy["run"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("blocking policy requires a run mapping")
	}
	if _, explicit := run["tests"]; !explicit {
		run["tests"] = true
	}
	linters, ok := policy["linters"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("blocking policy requires a linters mapping")
	}
	enabled, ok := linters["enable"].([]any)
	if !ok {
		return nil, fmt.Errorf("blocking policy requires an analyzer list")
	}
	names := make([]string, len(enabled))
	for index, value := range enabled {
		name, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("blocking analyzer names must be strings")
		}
		names[index] = name
	}
	slices.Sort(names)
	linters["enable"] = names
	return policy, nil
}

func validateBlockingPolicy(body []byte, approved map[string]any) error {
	policy, err := decodeBlockingPolicy(body)
	if err != nil {
		return err
	}
	for _, section := range []string{"version", "run", "formatters", "linters"} {
		if !reflect.DeepEqual(policy[section], approved[section]) {
			return fmt.Errorf("blocking policy differs from the approved expanded contract at %s", section)
		}
	}
	if !reflect.DeepEqual(policy, approved) {
		return fmt.Errorf("blocking policy has unexpected top-level overrides")
	}
	return nil
}

func policyMap(t *testing.T, policy map[string]any, keys ...string) map[string]any {
	t.Helper()
	for _, key := range keys {
		child, ok := policy[key].(map[string]any)
		if !ok {
			t.Fatalf("policy fixture %s is not a mapping", key)
		}
		policy = child
	}
	return policy
}

const expectedBlockingAnalyzers = 53

func TestBlockingPolicyAnalyzerRemoval(t *testing.T) {
	approved := approvedBlockingPolicy(t)
	names, ok := policyMap(t, approved, "linters")["enable"].([]string)
	if !ok || len(names) != expectedBlockingAnalyzers {
		t.Fatalf("approved blocking fixture must pin all %d analyzers, got %d", expectedBlockingAnalyzers, len(names))
	}
	for index, name := range names {
		t.Run(name, func(t *testing.T) {
			policy := approvedBlockingPolicy(t)
			policyMap(t, policy, "linters")["enable"] = append(slices.Clone(names[:index]), names[index+1:]...)
			body, err := yaml.Marshal(policy)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateBlockingPolicy(body, approved); err == nil {
				t.Fatal("contract accepted removal of", name)
			}
		})
	}
}

func TestBlockingPolicyControls(t *testing.T) {
	approved := approvedBlockingPolicy(t)
	names, ok := policyMap(t, approved, "linters")["enable"].([]string)
	if !ok || len(names) != expectedBlockingAnalyzers {
		t.Fatalf("approved blocking fixture must pin all %d analyzers, got %d", expectedBlockingAnalyzers, len(names))
	}
	unknown, duplicate := slices.Clone(names), slices.Clone(names)
	unknown[0], duplicate[0] = "not-an-analyzer", duplicate[1]
	for _, test := range []struct {
		name, path string
		value      any
		remove     bool
	}{
		{name: "version", path: "version", value: "1"},
		{name: "test-coverage", path: "run.tests", value: false},
		{name: "module-writes", path: "run.modules-download-mode", value: "mod"},
		{name: "timeout", path: "run.timeout", value: "10m"},
		{name: "build-selection", path: "run.build-tags", value: []string{"ignore"}},
		{name: "default-selection", path: "linters.default", value: "standard"},
		{name: "disabled-analyzer", path: "linters.disable", value: []string{"nilaway"}},
		{name: "missing-analyzers", path: "linters.enable", remove: true},
		{name: "unknown-analyzer", path: "linters.enable", value: unknown},
		{name: "duplicate-analyzer", path: "linters.enable", value: duplicate},
		{name: "formatter-removal", path: "formatters.enable", value: []string{"gci"}},
		{name: "import-prefix", path: "formatters.settings.gci.sections", value: []string{"standard", "default", "prefix(example.test)"}},
		{name: "vet-selection", path: "linters.settings.govet.enable-all", value: false},
		{name: "vet-disabled-checks", path: "linters.settings.govet.disable", value: []string{"fieldalignment", "shadow"}},
		{name: "staticcheck-reduction", path: "linters.settings.staticcheck", value: map[string]any{"checks": []string{"SA*"}}},
		{name: "cognitive-threshold", path: "linters.settings.gocognit.min-complexity", value: 100},
		{name: "nesting-threshold", path: "linters.settings.nestif.min-complexity", value: 100},
		{name: "interface-threshold", path: "linters.settings.interfacebloat.max", value: 100},
		{name: "enum-default", path: "linters.settings.exhaustive.default-signifies-exhaustive", value: true},
		{name: "sumtype-default", path: "linters.settings.gochecksumtype.default-signifies-exhaustive", value: true},
		{name: "struct-policy", path: "linters.settings.exhaustruct_v5.explicit-mode", value: false},
		{name: "nolint-explanation", path: "linters.settings.nolintlint.require-explanation", value: false},
		{name: "nolint-specificity", path: "linters.settings.nolintlint.require-specific", value: false},
		{name: "forbidden-apis", path: "linters.settings.forbidigo.forbid", value: []any{}},
		{name: "dependency-boundaries", path: "linters.settings.depguard.rules", value: map[string]any{}},
		{name: "nilaway-module", path: "linters.settings.custom.nilaway.type", value: "goplugin"},
		{name: "nilaway-scope", path: "linters.settings.custom.nilaway.settings.include-pkgs", value: "example.test"},
		{name: "nilaway-tests", path: "linters.settings.custom.nilaway.settings.exclude-test-files", value: "true"},
		{name: "nilaway-grouping", path: "linters.settings.custom.nilaway.settings.group-error-messages", value: "true"},
		{name: "nilaway-rendering", path: "linters.settings.custom.nilaway.settings.pretty-print", value: "true"},
		{name: "path-exclusion", path: "linters.exclusions.paths", value: []string{"pkg/"}},
		{name: "preset-override", path: "linters.exclusions.presets", value: []string{"comments"}},
		{name: "generated-exclusion", path: "linters.exclusions.generated", value: "strict"},
		{name: "rule-exclusion", path: "linters.exclusions.rules", value: []any{
			map[string]any{"path": ".*", "linters": []string{"nilaway"}},
		}},
		{name: "settings-removal", path: "linters.settings", remove: true},
		{name: "issue-cap", path: "issues", value: map[string]any{"max-issues-per-linter": 1}},
		{name: "duplicate-cap", path: "issues", value: map[string]any{"max-same-issues": 1}},
		{name: "new-only-baseline", path: "issues", value: map[string]any{"new-from-rev": "HEAD"}},
		{name: "line-deduplication", path: "issues", value: map[string]any{"uniq-by-line": true}},
		{name: "exit-override", path: "run.issues-exit-code", value: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := approvedBlockingPolicy(t)
			keys := strings.Split(test.path, ".")
			parent := policyMap(t, policy, keys[:len(keys)-1]...)
			key := keys[len(keys)-1]
			if test.remove {
				delete(parent, key)
			} else {
				parent[key] = test.value
			}
			body, err := yaml.Marshal(policy)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateBlockingPolicy(body, approved); err == nil {
				t.Fatal("contract accepted changed blocking policy at", test.path)
			}
		})
	}
}

func TestBlockingPolicyEquivalentForms(t *testing.T) {
	approved := approvedBlockingPolicy(t)
	for _, name := range []string{"comments", "explicit-tests", "implicit-tests", "analyzer-order"} {
		t.Run(name, func(t *testing.T) {
			policy := approvedBlockingPolicy(t)
			switch name {
			case "explicit-tests":
				policyMap(t, policy, "run")["tests"] = true
			case "implicit-tests":
				delete(policyMap(t, policy, "run"), "tests")
			case "analyzer-order":
				linters := policyMap(t, policy, "linters")
				names, ok := linters["enable"].([]string)
				if !ok {
					t.Fatal("policy fixture lost its analyzer list")
				}
				slices.Reverse(names)
			}
			body, err := yaml.Marshal(policy)
			if err != nil {
				t.Fatal(err)
			}
			if name == "comments" {
				body = append([]byte("# Semantically unchanged policy.\n\n"), body...)
			}
			before := bytes.Clone(body)
			if err := validateBlockingPolicy(body, approved); err != nil || !bytes.Equal(body, before) {
				t.Fatal("equivalent policy rejected or input modified", err)
			}
		})
	}
}

func TestBlockingPolicyInvalidDocuments(t *testing.T) {
	approved := approvedBlockingPolicy(t)
	valid, err := yaml.Marshal(approved)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, body string
	}{
		{name: "empty"},
		{name: "null", body: "null"},
		{name: "sequence", body: "[]"},
		{name: "syntax", body: "run: ["},
		{name: "duplicate", body: string(valid) + "version: '2'\n"},
		{name: "missing-run", body: "linters: {enable: [govet]}"},
		{name: "missing-linters", body: "run: {}"},
		{name: "analyzer-type", body: "run: {}\nlinters: {enable: govet}"},
		{name: "analyzer-element", body: "run: {}\nlinters: {enable: [123]}"},
		{name: "extra-document", body: string(valid) + "---\nrun: {tests: false}\n"},
		{name: "empty-extra-document", body: string(valid) + "---\n"},
		{name: "invalid-extra-document", body: string(valid) + "---\n["},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateBlockingPolicy([]byte(test.body), approved); err == nil {
				t.Fatal("contract accepted invalid or incomplete policy document")
			}
		})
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
			// Exercise paths containing whitespace and shell metacharacters.
			directory := filepath.Join(t.TempDir(), "quality $ fixture")
			if err := os.Mkdir(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			fixture := qualityFixtureRoot(t, directory)
			root := fixture.Name()
			write := func(path, body string, mode os.FileMode) {
				t.Helper()
				if err := fixture.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := fixture.WriteFile(path, []byte(body), mode); err != nil {
					t.Fatal(err)
				}
			}
			write("Makefile", string(makefile), 0o600)
			write(".golangci.yml", "version: \"2\"\n", 0o600)
			for _, directory := range []string{"pkg", "cmd", "internal", "tools"} {
				if err := fixture.Mkdir(directory, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			body := "package fixture\n"
			module := "module example.test/qualityfixture\n\ngo 1.26.0\n"
			if test.name == "tidy" {
				pflagVersion := requiredRootModuleVersion(t, "github.com/spf13/pflag")
				body += "\nimport _ \"github.com/spf13/pflag\"\n"
				module += "\nrequire github.com/spf13/pflag " + pflagVersion + " // indirect\n"
				sum, err := os.ReadFile(filepath.Join("..", "..", "go.sum"))
				if err != nil {
					t.Fatal(err)
				}
				write("go.sum", string(sum), 0o600)
			}
			write("go.mod", module, 0o600)
			write("pkg/fixture/fixture.go", body, 0o600)
			sdkModule, sdkBody := "module example.test/sdkfixture\n\ngo 1.26.0\n", "package sdkfixture\n"
			if test.name == "sdk-tidy" {
				pflagVersion := requiredRootModuleVersion(t, "github.com/spf13/pflag")
				sdkModule += "\nrequire github.com/spf13/pflag " + pflagVersion + " // indirect\n"
				sdkBody += "\nimport _ \"github.com/spf13/pflag\"\n"
				sum, err := os.ReadFile(filepath.Join("..", "..", "go.sum"))
				if err != nil {
					t.Fatal(err)
				}
				write("ad/go.sum", string(sum), 0o600)
			}
			write("ad/go.mod", sdkModule, 0o600)
			write("ad/fixture.go", sdkBody, 0o600)
			consumerBody := "package consumerfixture\n"
			switch test.name {
			case "dns-consumer-format":
				consumerBody += "\nfunc example(){println(\"drift\")}\n"
			case "dns-consumer-format-syntax":
				consumerBody += "\nfunc (\n"
			}
			write("integration/library-consumers/ad-dns/go.mod", "module example.test/dnsconsumerfixture\n\ngo 1.26.0\n", 0o600)
			write("integration/library-consumers/ad-dns/fixture.go", consumerBody, 0o600)
			write("integration/library-consumers/combined/go.mod", "module example.test/combinedfixture\n\ngo 1.26.0\n", 0o600)
			write("integration/library-consumers/combined/fixture.go", "package combinedfixture\n", 0o600)
			windows := "//go:build windows\n\npackage fixture\n"
			switch test.name {
			case "format":
				windows += "\nfunc example(){println(\"drift\")}\n"
			case "format-syntax":
				windows += "\nfunc ("
			}
			write("internal/fixture_windows.go", windows, 0o600)
			sdkWindows := "//go:build windows\n\npackage sdkfixture\n"
			switch test.name {
			case "sdk-format":
				sdkWindows += "\nfunc example(){println(\"drift\")}\n"
			case "sdk-format-syntax":
				sdkWindows += "\nfunc ("
			}
			write("ad/fixture_windows.go", sdkWindows, 0o600)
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
				write("tools/staticcheck", script, 0o700)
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
				write("tools/golangci-lint-report", script, 0o700)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			// Make turns these overrides into recipe text. Expand paths only
			// in the shell, inside the recipes' quoted arguments.
			const (
				tools = "TOOLS_DIR=$$ADBIND_QUALITY_TOOLS"
				goCmd = `GO=env -u GOROOT GOTOOLCHAIN=local "$$ADBIND_QUALITY_GO"`
			)
			var cmd *exec.Cmd
			switch test.target {
			case "quality":
				cmd = exec.CommandContext(ctx, "make", "--no-print-directory", "quality", tools, goCmd)
			case "format":
				cmd = exec.CommandContext(ctx, "make", "--no-print-directory", "format", tools, goCmd)
			case "tidy":
				cmd = exec.CommandContext(ctx, "make", "--no-print-directory", "tidy", tools, goCmd)
			case "lint":
				cmd = exec.CommandContext(ctx, "make", "--no-print-directory", "lint", tools, goCmd)
			case "golangci":
				cmd = exec.CommandContext(ctx, "make", "--no-print-directory", "golangci", tools, goCmd)
			case "sdk-format":
				cmd = exec.CommandContext(ctx, "make", "--no-print-directory", "sdk-format", tools, goCmd)
			case "sdk-tidy":
				cmd = exec.CommandContext(ctx, "make", "--no-print-directory", "sdk-tidy", tools, goCmd)
			case "sdk-lint":
				cmd = exec.CommandContext(ctx, "make", "--no-print-directory", "sdk-lint", tools, goCmd)
			case "sdk-golangci":
				cmd = exec.CommandContext(ctx, "make", "--no-print-directory", "sdk-golangci", tools, goCmd)
			case "sdk-dns-consumer-check":
				cmd = exec.CommandContext(ctx, "make", "--no-print-directory", "sdk-dns-consumer-check", tools, goCmd)
			case "sdk-combined-consumer-check":
				cmd = exec.CommandContext(ctx, "make", "--no-print-directory", "sdk-combined-consumer-check", tools, goCmd)
			default:
				t.Fatalf("unsupported quality fixture target %q", test.target)
			}
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "GOPROXY=off",
				"ADBIND_QUALITY_TOOLS="+filepath.Join(root, "tools"), "ADBIND_QUALITY_GO="+goBinary)
			output, err := cmd.CombinedOutput()
			if test.diagnostic == "" {
				if err != nil {
					t.Fatalf("clean gate failed: %v\n%s", err, output)
				}
			} else if err == nil || !strings.Contains(string(output), test.diagnostic) {
				t.Fatalf("gate did not reject %s: %v\n%s", test.name, err, output)
			}
			after, err := fixture.ReadFile("internal/fixture_windows.go")
			if err != nil || !bytes.Equal(after, []byte(windows)) {
				t.Fatal("formatter check modified source", err)
			}
			after, err = fixture.ReadFile("go.mod")
			if err != nil || !bytes.Equal(after, []byte(module)) {
				t.Fatal("tidy check modified the module", err)
			}
			after, err = fixture.ReadFile("ad/go.mod")
			if err != nil || !bytes.Equal(after, []byte(sdkModule)) {
				t.Fatal("tidy check modified the SDK module", err)
			}
			after, err = fixture.ReadFile("ad/fixture_windows.go")
			if err != nil || !bytes.Equal(after, []byte(sdkWindows)) {
				t.Fatal("formatter check modified SDK source", err)
			}
		})
	}
}

func requiredRootModuleVersion(t *testing.T, modulePath string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatalf("read root go.mod: %v", err)
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == modulePath {
			return fields[1]
		}
		if len(fields) >= 3 && fields[0] == "require" && fields[1] == modulePath {
			return fields[2]
		}
	}
	t.Fatalf("module %s not found in root go.mod", modulePath)
	return ""
}
