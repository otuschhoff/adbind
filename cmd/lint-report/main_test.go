package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateReport(t *testing.T) {
	const enabled = `"Report":{"Linters":[{"Name":"nilaway","Enabled":true},{"Name":"unused","Enabled":true}]}`
	for _, test := range []struct {
		name, body, diagnostic string
		nilaway, unused        int
	}{
		{"empty", `{"Issues":[],` + enabled + `}`, "", 0, 0},
		{
			"findings",
			`{"Issues":[{"FromLinter":"nilaway"},{"FromLinter":"nilaway"},{"FromLinter":"unused"}],` + enabled + `}`,
			"", 2, 1,
		},
		{"syntax", `{`, "decode JSON", 0, 0},
		{"trailing", `{"Issues":[],` + enabled + `} {}`, "decode JSON", 0, 0},
		{"missing-envelope", `{}`, "missing complete", 0, 0},
		{"null-issues", `{"Issues":null,` + enabled + `}`, "missing complete", 0, 0},
		{
			"missing-plugin",
			`{"Issues":[],"Report":{"Linters":[{"Name":"unused","Enabled":true}]}}`,
			"nilaway was not enabled", 0, 0,
		},
		{
			"disabled-plugin",
			`{"Issues":[],"Report":{"Linters":[{"Name":"nilaway","Enabled":false}]}}`,
			"nilaway was not enabled", 0, 0,
		},
		{"typecheck", `{"Issues":[{"FromLinter":"typecheck"}],` + enabled + `}`, "loading/typechecking failure", 0, 0},
		{"empty-linter", `{"Issues":[{}],` + enabled + `}`, "non-report analyzer", 0, 0},
		{
			"nilaway-prefix-from-another-analyzer",
			`{"Issues":[{"FromLinter":"unused","Text":"INTERNAL ERROR"}],` + enabled + `}`,
			"", 0, 1,
		},
		{
			"nilaway-error",
			`{"Issues":[{"FromLinter":"nilaway","Text":"INTERNAL ERROR(s): unsupported construct"}],` + enabled + `}`,
			"NilAway internal failure", 0, 0,
		},
		{
			"nilaway-panic",
			`{"Issues":[{"FromLinter":"nilaway","Text":"INTERNAL PANIC: failure"}],` + enabled + `}`,
			"NilAway internal failure", 0, 0,
		},
		{"analyzer-error", `{"Issues":[],"Report":{"Error":"synthetic failure"}}`, "analyzer error: synthetic failure", 0, 0},
		{"warning", `{"Issues":[],"Report":{"Warnings":[{"Text":"partial analysis"}]}}`, "partial analysis", 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			counts, err := validateReport([]byte(test.body), []string{"nilaway", "unused"})
			if test.diagnostic != "" {
				if err == nil || !strings.Contains(err.Error(), test.diagnostic) || counts != nil {
					t.Fatalf("unexpected failure classification: %v, %v", counts, err)
				}
				return
			}
			if err != nil || len(counts) != 2 || counts["nilaway"] != test.nilaway || counts["unused"] != test.unused {
				t.Fatalf("unexpected complete inventory: %v, %v", counts, err)
			}
		})
	}
}

type failedWriter struct{ err error }

func (w failedWriter) Write([]byte) (int, error) { return 0, w.err }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestRun(t *testing.T) {
	dir := t.TempDir()
	configPath, reportPath := filepath.Join(dir, "config.yml"), filepath.Join(dir, "report.json")
	config := []byte("linters:\n  default: none\n  enable: [nilaway, unused]\n")
	if err := os.WriteFile(configPath, config, 0o600); err != nil {
		t.Fatal(err)
	}
	body := `{"Issues":[{"FromLinter":"nilaway"}],"Report":{"Linters":[
		{"Name":"nilaway","Enabled":true},{"Name":"unused","Enabled":true}]}}`
	if err := os.WriteFile(reportPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-config", configPath, "-report", reportPath}
	var out bytes.Buffer
	want := "Validated report-only inventory: " + reportPath + "\nnilaway: 1\nunused: 0\n"
	if err := run(args, &out); err != nil || out.String() != want {
		t.Fatalf("report must include findings and zero-result analyzers: %q, %v", out.String(), err)
	}
	failure := errors.New("output unavailable")
	if err := run(args, failedWriter{failure}); !errors.Is(err, failure) {
		t.Fatal("lost output failure", err)
	}
	if err := run(args, shortWriter{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("short output must not report success", err)
	}
	for _, invalid := range [][]string{nil, {"-unknown"}, {"-report", reportPath, "extra"}} {
		if err := run(invalid, io.Discard); !errors.Is(err, errUsage) {
			t.Fatal("accepted invalid report arguments", invalid)
		}
	}
	out.Reset()
	if err := run([]string{"-help"}, &out); !errors.Is(err, flag.ErrHelp) {
		t.Fatal("help must retain the successful-help sentinel", err)
	}
	if !strings.Contains(out.String(), "Usage of lint-report:") {
		t.Fatal("help output is missing")
	}
	missingConfig := []string{"-config", filepath.Join(dir, "missing"), "-report", reportPath}
	if err := run(missingConfig, io.Discard); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("lost missing-config cause", err)
	}
	missingReport := []string{"-config", configPath, "-report", filepath.Join(dir, "missing")}
	if err := run(missingReport, io.Discard); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("lost missing-report cause", err)
	}
}
