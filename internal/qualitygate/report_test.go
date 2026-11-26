//go:build linux

package qualitygate

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"
)

func qualityFixtureRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

func TestRequestedAnalyzerConfiguration(t *testing.T) {
	repo := qualityFixtureRoot(t, "../..")
	read := func(name string) []byte {
		t.Helper()
		body, err := repo.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	type analyzerConfiguration struct {
		Version string
		Run     struct {
			Tests   bool
			Modules string `yaml:"modules-download-mode"`
		}
		Linters struct {
			Default  string
			Enable   []string
			Settings struct {
				Custom map[string]struct {
					Type     string
					Settings map[string]string
				}
			}
			Exclusions struct {
				Generated string
				Presets   []string
				Paths     []string
				Rules     []any
			}
		}
		Issues struct {
			PerLinter int  `yaml:"max-issues-per-linter"`
			Same      int  `yaml:"max-same-issues"`
			Unique    bool `yaml:"uniq-by-line"`
		}
	}
	var report analyzerConfiguration
	if err := yaml.Unmarshal(read(".golangci-report.yml"), &report); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"exhaustive", "gochecksumtype", "exhaustruct_v5", "nilaway", "cyclop",
		"errcheck", "funlen", "funcorder", "exptostd", "goconst", "gocognit",
		"gosec", "lll", "mnd", "modernize", "nilnil", "perfsprint", "prealloc",
		"unparam", "unused", "usestdlibvars", "sloglint", "interfacebloat",
	}
	if report.Version != "2" || !report.Run.Tests || report.Run.Modules != "readonly" ||
		report.Linters.Default != "none" || !slices.Equal(report.Linters.Enable, want) {
		t.Fatal("requested analyzers or maintained/test coverage changed")
	}
	exclusions := report.Linters.Exclusions
	if exclusions.Generated != "disable" || len(exclusions.Presets)+len(exclusions.Paths)+len(exclusions.Rules) != 0 ||
		report.Issues.PerLinter != 0 || report.Issues.Same != 0 || report.Issues.Unique {
		t.Fatal("reports must include generated code and untruncated, duplicate-preserving diagnostics")
	}
	nilaway := report.Linters.Settings.Custom["nilaway"]
	if nilaway.Type != "module" ||
		nilaway.Settings["include-pkgs"] != "github.com/otuschhoff/adbind" ||
		nilaway.Settings["exclude-test-files"] != "false" ||
		nilaway.Settings["group-error-messages"] != "false" {
		t.Fatal("official NilAway module analysis scope or diagnostic grouping changed")
	}
	var blocking analyzerConfiguration
	if err := yaml.Unmarshal(read(".golangci.yml"), &blocking); err != nil {
		t.Fatal(err)
	}
	blockingNilaway := blocking.Linters.Settings.Custom["nilaway"]
	if !slices.Contains(blocking.Linters.Enable, "nilaway") ||
		blockingNilaway.Type != "module" ||
		blockingNilaway.Settings["include-pkgs"] != nilaway.Settings["include-pkgs"] ||
		blockingNilaway.Settings["exclude-test-files"] != "false" ||
		blockingNilaway.Settings["group-error-messages"] != "false" {
		t.Fatal("blocking NilAway must analyze owned packages and tests using the official module adapter")
	}
	var build struct {
		Version, Name string
		Plugins       []struct {
			Module, Import, Version, Path string
		}
	}
	if err := yaml.Unmarshal(read(".custom-gcl.yml"), &build); err != nil {
		t.Fatal(err)
	}
	if build.Version != "v2.15.0" || build.Name != "golangci-lint-report" || len(build.Plugins) != 1 {
		t.Fatal("report binary must pin golangci-lint and the official module adapter")
	}
	plugin := build.Plugins[0]
	if plugin.Module != "go.uber.org/nilaway" || plugin.Import != plugin.Module+"/cmd/gclplugin" ||
		plugin.Version != "v0.0.0-20261112030514-ccd005690d1e" || plugin.Path != "" {
		t.Fatal("NilAway must use an immutable upstream pin, not a local replacement")
	}
	hash := sha256.Sum256([]byte(plugin.Module + "@" + plugin.Version))
	version := build.Version + "-custom-gcl-" + strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsNumber(r) || r == '.' || r == '/' {
			return r
		}
		return -1
	}, base64.URLEncoding.EncodeToString(hash[:]))
	makefile := string(read("Makefile"))
	for _, required := range []string{
		"GOLANGCI_REPORT_VERSION := " + version,
		"golangci: lint-plugin-tool-check",
		"sdk-golangci: lint-plugin-tool-check",
		"lint-report-tool-check: lint-plugin-tool-check",
		"check: quality resources query-support build test vet race shuffle " +
			"sdk-check sdk-dns-consumer-check sdk-combined-consumer-check lint-report",
		"sdk-check: sdk-quality sdk-build sdk-test sdk-vet sdk-race sdk-shuffle sdk-lint-report",
		"lint-report: root-lint-report sdk-lint-report",
		"$(MAKE) lint-report-tools",
	} {
		if !strings.Contains(makefile, required) {
			t.Fatalf("missing automatic/pinned analyzer wiring: %s", required)
		}
	}
	workflow := string(read(".github/workflows/check.yml"))
	var workflowConfiguration map[string]any
	if err := yaml.Unmarshal([]byte(workflow), &workflowConfiguration); err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"goos: [linux, windows]", "make lint-report LINT_REPORT_GOOS=${{ matrix.goos }}",
		"if: always()", "path: lint-reports/",
		"& $golangciBuilder custom --destination",
		`"bin/golangci-lint-report.exe"`,
		`$version -ne "` + version + `"`,
	} {
		if !strings.Contains(workflow, required) {
			t.Fatalf("missing independent platform report/upload wiring: %s", required)
		}
	}
}

func TestAnalyzerReportControls(t *testing.T) {
	makefile, err := os.ReadFile(filepath.Join("..", "..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	goRoot, err := exec.CommandContext(t.Context(), "go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	goBinary := filepath.Join(strings.TrimSpace(string(goRoot)), "bin", "go")
	config, err := os.ReadFile(filepath.Join("..", "..", ".golangci-report.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var selected struct{ Linters struct{ Enable []string } }
	if err := yaml.Unmarshal(config, &selected); err != nil {
		t.Fatal(err)
	}
	enabled := make([]map[string]any, 0, len(selected.Linters.Enable))
	for _, name := range selected.Linters.Enable {
		enabled = append(enabled, map[string]any{"Name": name, "Enabled": true})
	}
	for _, test := range []struct {
		name, diagnostic string
	}{
		{"clean", ""},
		{"findings", ""},
		{"missing", "Missing pinned golangci-lint report binary"},
		{"wrong-version", "Wrong golangci-lint report/plugin version"},
		{"version-status", "Wrong golangci-lint report/plugin version"},
		{"config", "synthetic config failure"},
		{"plugin", "synthetic missing module plugin"},
		{"root-load", "synthetic root loading failure"},
		{"sdk-analyzer", "synthetic SDK analyzer failure"},
		{"typecheck", "loading/typechecking failure"},
		{"empty-report", "missing complete issues/report envelope"},
		{"missing-report", "read analyzer report"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			fixture := qualityFixtureRoot(t, root)
			repo := qualityFixtureRoot(t, "../..")
			write := func(name, body string, mode os.FileMode) {
				t.Helper()
				if err := fixture.MkdirAll(filepath.Dir(name), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := fixture.WriteFile(name, []byte(body), mode); err != nil {
					t.Fatal(err)
				}
			}
			write("Makefile", string(makefile), 0o600)
			write("ad/fixture", "", 0o600)
			write(".golangci-report.yml", string(config), 0o600)
			write("go.mod", "module example.test/reportfixture\n\ngo 1.26.0\n\nrequire gopkg.in/yaml.v3 v3.0.1\n", 0o600)
			for _, name := range []string{"go.sum", "cmd/lint-report/main.go"} {
				body, err := repo.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				write(name, string(body), 0o600)
			}
			issues := []map[string]string{}
			if test.name == "findings" {
				issues = append(issues, map[string]string{"FromLinter": "nilaway"})
			}
			if test.name == "typecheck" {
				issues = append(issues, map[string]string{"FromLinter": "typecheck"})
			}
			report, err := json.Marshal(map[string]any{
				"Issues": issues, "Report": map[string]any{"Linters": enabled},
			})
			if err != nil {
				t.Fatal(err)
			}
			if test.name == "empty-report" {
				report = []byte("{}")
			}
			write("report.json", string(report), 0o600)
			if test.name == "missing-report" {
				write("lint-reports/root-windows.json", string(report), 0o600)
			}
			if test.name != "missing" {
				script := `#!/bin/sh
case "$*" in
  'version --short')
    case "$REPORT_CASE" in
      wrong-version) echo unpinned; exit 0;;
      version-status) echo pinned-fixture; exit 7;;
    esac
    echo pinned-fixture; exit 0;;
  'config verify --config=.golangci-report.yml')
    if [ "$REPORT_CASE" = config ]; then echo 'synthetic config failure' >&2; exit 3; fi
    exit 0;;
  'linters --config=.golangci-report.yml --json')
    if [ "$REPORT_CASE" = plugin ]; then echo 'synthetic missing module plugin' >&2; exit 3; fi
    echo '{"Enabled":[{"name":"nilaway"}]}'; exit 0;;
esac
test "$GOPROXY" = off && test "$GOWORK" = off && test "$GOOS" = windows &&
test "$GOARCH" = amd64 && test "$CGO_ENABLED" = 0 || exit 90
case " $* " in *' --issues-exit-code=0 '*) ;; *) exit 91;; esac
case "$*" in
  'run --config=.golangci-report.yml '*)
    case "$*" in *' ./pkg/... ./cmd/... ./internal/...') ;; *) exit 92;; esac
    if [ "$REPORT_CASE" = root-load ]; then echo 'synthetic root loading failure' >&2; exit 3; fi
    echo root > report-root;;
  'run --config=../.golangci-report.yml '*)
    case "$*" in *' ./...') ;; *) exit 93;; esac
    if [ "$REPORT_CASE" = sdk-analyzer ]; then echo 'synthetic SDK analyzer failure' >&2; exit 3; fi
    echo sdk > ../report-sdk;;
  *) exit 94;;
esac
if [ "$REPORT_CASE" != missing-report ]; then
  for arg do
    case "$arg" in
      --output.json.path=*) cp "$REPORT_FIXTURE_DIR/report.json" "${arg#--output.json.path=}" || exit 95;;
    esac
  done
fi
if [ "$REPORT_CASE" = findings ]; then echo '489 issues (nilaway)'; fi
`
				write("tools/golangci-lint-report", script, 0o700)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "make", "--no-print-directory", "lint-report",
				"TOOLS_DIR=$(REPORT_FIXTURE_DIR)/tools",
				`GO=env -u GOROOT GOTOOLCHAIN=local "$$REPORT_FIXTURE_GO"`,
				"GOLANGCI_REPORT_VERSION=pinned-fixture", "LINT_REPORT_GOOS=windows")
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "GOPROXY=off", "REPORT_CASE="+test.name,
				"REPORT_FIXTURE_DIR="+root, "REPORT_FIXTURE_GO="+goBinary)
			output, err := cmd.CombinedOutput()
			if test.diagnostic != "" {
				if err == nil || !strings.Contains(string(output), test.diagnostic) {
					t.Fatalf("report did not reject %s: %v\n%s", test.name, err, output)
				}
				return
			}
			if err != nil {
				t.Fatalf("report unexpectedly failed: %v\n%s", err, output)
			}
			for _, name := range []string{"report-root", "report-sdk", "lint-reports/enabled.json"} {
				if _, err := os.Stat(filepath.Join(root, name)); err != nil {
					t.Fatal("missing root/SDK report or plugin manifest", name, err)
				}
			}
		})
	}
}
