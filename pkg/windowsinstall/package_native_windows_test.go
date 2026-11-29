package windowsinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

var (
	packageBinary  = flag.String("w16-binary", "", "Absolute local path to the approved extracted adbind.exe build")
	packageControl = flag.String("w16-adctl", "", "Absolute local path to the approved extracted adctl.exe build")
	packageKeytab  = flag.String("w16-keytab", "", "Protected task-owned temporary W16 lab.keytab")
	packageDomain  = flag.String("w16-domain", "", "Explicit approved read-only AD domain")
	packagePrefix  = flag.String("qualification-prefix", "adbind-w16-", "Isolated instance prefix: adbind-w16- or adbind-w17-")
)

func TestW16NativeCleanPackageInstallation(t *testing.T) {
	if *packageBinary == "" || *packageControl == "" || *packageKeytab == "" || *packageDomain == "" {
		t.Skip("explicit isolated clean-package/service/read-only AD consent required")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("clean package install qualification requires manual elevation")
	}
	if *packagePrefix != "adbind-w16-" && *packagePrefix != "adbind-w17-" {
		t.Fatal("unsupported isolated qualification prefix")
	}
	if filepath.Base(*packageKeytab) != "lab.keytab" || !strings.HasPrefix(filepath.Base(filepath.Dir(*packageKeytab)), *packagePrefix) {
		t.Fatal("qualification requires a protected task-owned credential copy")
	}
	name := strings.Replace(nativeName(t), "adbind-w14-", *packagePrefix, 1)
	t.Cleanup(func() { nativeCleanup(t, name) })
	root := filepath.Join(t.TempDir(), "private")
	if err := windowsplatform.PreparePrivateDirectory(root); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(root, "source.yaml")
	body := "runtime: {profile: windows_proxy}\ndomain: {dns_domain: " + *packageDomain +
		"}\nldap: {use_tls: false, protection: gss_seal}\nlisteners:\n  dns: {port: 12553}\n  kerberos: {port: 12588}\n  ldap: {port: 12389}\nlogging:\n  file: {enabled: true}\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture := serviceCommandFixture{
		control: *packageControl, name: name, config: cfg, binary: *packageBinary, keytab: *packageKeytab,
	}
	run := func(operation string, options ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		cmd := fixture.command(ctx, t, append([]string{operation, "--name", name}, options...))
		var output, diagnostics bytes.Buffer
		cmd.Stdout, cmd.Stderr = &output, &diagnostics
		if err := cmd.Run(); err != nil {
			t.Fatalf("clean package command %s failed: %v; diagnostics=%s", operation, err, diagnostics.String())
		}
		return output.Bytes()
	}
	var installed Result
	if err := json.Unmarshal(run("enable", "--config", cfg, "--binary", fixture.binary,
		"--keytab", fixture.keytab, "--require-ready", "--json"), &installed); err != nil ||
		installed.Status == nil || installed.Status.Readiness != "ready" || installed.Status.Policy == nil ||
		installed.Status.Policy.Protection != "gss_seal" || installed.Status.LDAPMetrics == nil {
		t.Fatal("clean package did not install a ready, fully wired runtime", err)
	}
	var shown ServiceView
	if err := json.Unmarshal(run("show", "--json"), &shown); err != nil ||
		shown.Settings == nil || shown.Keytab == nil || shown.Keytab.State != "valid-aes" || shown.Daemon == nil ||
		shown.Daemon.Revision != 1 || shown.Generation != shown.Daemon.Generation {
		t.Fatal("clean package effective/managed status mismatch", err, shown)
	}
	run("restart", "--require-ready", "--json")
	run("log", "--source", "eventlog", "--lines", "3", "--json")
	run("log", "--source", "file", "--lines", "3", "--json")
	run("disable", "--json")
	paths, err := instancePaths(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{paths.Config, paths.Keytab, filepath.Join(paths.DataDir, "installation.json")} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal("disable deleted a managed clean-install resource", err)
		}
	}
	if _, err := os.Stat(*packageKeytab); err != nil {
		t.Fatal("disable deleted or made the temporary source unavailable", err)
	}
}
