package librarycontract

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	baselineLDAPVersion  = "v3.4.6"
	canonicalLDAPVersion = "v3.5.1"
	forkLDAPVersion      = "v3.5.1"
)

func libraryRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func libraryEnvironment(changes map[string]string) []string {
	result := make([]string, 0, len(os.Environ())+len(changes))
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if _, replace := changes[key]; !replace {
			result = append(result, entry)
		}
	}
	for key, value := range changes {
		result = append(result, key+"="+value)
	}
	return result
}

func TestExternalConsumerLDAPSelection(t *testing.T) {
	version := os.Getenv("ADBIND_LIBRARY_CONSUMER_LDAP_VERSION")
	if version == "" {
		t.Skip("explicit offline L0 consumer probe; prepare the selected LDAP module before running")
	}
	expect := os.Getenv("ADBIND_LIBRARY_CONSUMER_EXPECT")
	if expect != "missing-ap-options" && expect != "build" {
		t.Fatal("set ADBIND_LIBRARY_CONSUMER_EXPECT to missing-ap-options or build")
	}
	if (expect == "missing-ap-options" && version != baselineLDAPVersion) ||
		(expect == "build" && version != canonicalLDAPVersion) {
		t.Fatal("L0 probes require the frozen original or source-equivalent canonical version")
	}
	root, directory := libraryRoot(t), t.TempDir()
	module := "module example.test/adbind-consumer\n\ngo 1.26.0\n\n" +
		"require (\n github.com/otuschhoff/adbind v0.0.0\n github.com/otuschhoff/ldap/v3 " + version + "\n)\n\n" +
		"replace github.com/otuschhoff/adbind => " + strconv.Quote(filepath.ToSlash(root)) + "\n" +
		"replace github.com/otuschhoff/adbind/ad => " + strconv.Quote(filepath.ToSlash(filepath.Join(root, "ad"))) + "\n"
	selectedLDAPModule := "github.com/otuschhoff/ldap/v3"
	if expect == "missing-ap-options" {
		// Freeze the original unsupported vendor API independently of later
		// application/SDK requirements that now select the corrected version.
		selectedLDAPModule = "github.com/go-ldap/ldap/v3"
		module = "module example.test/adbind-consumer\n\ngo 1.26.0\n\nrequire github.com/go-ldap/ldap/v3 " + version + "\n"
	}
	destination := openFixtureRoot(t, directory)
	if err := destination.WriteFile("go.mod", []byte(module), 0o600); err != nil {
		t.Fatal(err)
	}
	tree := openFixtureRoot(t, root)
	for name, source := range map[string]string{
		"main.go": filepath.Join("internal", "librarycontract", "testdata", "consumer", "main.go"),
		"go.sum":  "go.sum",
	} {
		body, err := tree.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := destination.WriteFile(name, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if expect == "missing-ap-options" {
		source := "package main\nimport \"github.com/go-ldap/ldap/v3\"\nvar _ = (*ldap.Conn).GSSAPIBindRequestWithAPOptions\nfunc main() {}\n"
		if err := destination.WriteFile("main.go", []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	environment := libraryEnvironment(map[string]string{
		"GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off",
	})
	list := exec.CommandContext(ctx, "go", "list", "-mod=mod", "-m", "-f",
		"{{.Path}} {{.Version}} {{if .Replace}}replace={{.Replace.Path}}{{end}}", selectedLDAPModule)
	list.Dir, list.Env = directory, environment
	selection, err := list.CombinedOutput()
	if err != nil {
		t.Fatalf("consumer module selection failed (not contract evidence): %v\n%s", err, selection)
	}
	if strings.TrimSpace(string(selection)) != selectedLDAPModule+" "+version {
		t.Fatalf("consumer inherited an unexpected replacement/version: %s", selection)
	}
	t.Logf("consumer selected %s", strings.TrimSpace(string(selection)))
	build := exec.CommandContext(ctx, "go", "build", "-mod=mod", "-o", "consumer", ".")
	build.Dir, build.Env = directory, environment
	output, err := build.CombinedOutput()
	if expect == "build" {
		if err != nil {
			t.Fatalf("consumer failed: %v\n%s", err, output)
		}
		return
	}
	var failure *exec.ExitError
	missingOptions := strings.Contains(string(output), "GSSAPIBindRequestWithAPOptions undefined") ||
		strings.Contains(string(output), "InitSecContextWithOptions undefined")
	if !errors.As(err, &failure) || !missingOptions ||
		strings.Contains(string(output), "module lookup disabled") {
		t.Fatalf("expected the actual unsupported LDAP API, not a setup failure: %v\n%s", err, output)
	}
	t.Logf("expected downstream incompatibility:\n%s", output)
}
