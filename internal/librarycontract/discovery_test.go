package librarycontract

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSDKIndependentDiscoveryConsumer(t *testing.T) {
	t.Parallel()
	root, directory := libraryRoot(t), t.TempDir()
	sdk := filepath.Join(directory, "sdk")
	consumer := filepath.Join(directory, "consumer")
	if err := os.CopyFS(sdk, os.DirFS(filepath.Join(root, "ad"))); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(consumer, os.DirFS(filepath.Join(root, "integration", "library-consumers", "discovery"))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	run := func(platform string, arguments ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, "go", arguments...)
		cmd.Dir = consumer
		cmd.Env = libraryEnvironment(map[string]string{
			"GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off",
			"GOOS": platform, "GOARCH": runtime.GOARCH, "CGO_ENABLED": "0",
		})
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("independent discovery consumer %s %v: %v\n%s", platform, arguments, err, output)
		}
		return output
	}
	run("linux", "mod", "edit", "-replace="+sdkModule+"="+filepath.ToSlash(sdk))
	run("linux", "mod", "tidy")
	for _, platform := range []string{"linux", "windows"} {
		packages, err := readPackageStream(run(platform, "list", "-mod=readonly", "-deps", "-test", "-json", "./..."))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, pkg := range packages {
			if pkg.ImportPath == sdkModule+"/discovery" {
				found = true
			}
			if pkg.Module != nil && forbiddenModule(pkg.Module.Path) {
				t.Fatal("discovery consumer requires application module", pkg.Module)
			}
			for _, prefix := range []string{
				"github.com/go-ldap/ldap", "github.com/jcmturner/gokrb5", "github.com/otuschhoff/gokrb5",
				"github.com/go-asn1-ber/asn1-ber", sdkModule + "/discovery/netlogon",
			} {
				if within(pkg.ImportPath, prefix) {
					t.Fatal("discovery-only consumer pulled in an optional feature", pkg.ImportPath)
				}
			}
		}
		if !found {
			t.Fatal("consumer did not actually import discovery")
		}
		t.Logf("%s discovery-only graph: %d package nodes, no LDAP/Kerberos/BER/daemon", platform, len(packages))
	}
	native := filepath.Join(directory, "consumer-native.exe")
	run(runtime.GOOS, "build", "-trimpath", "-mod=readonly", "-o", native, ".")
	run("windows", "build", "-trimpath", "-mod=readonly", "-o", filepath.Join(directory, "consumer-windows.exe"), ".")
	readonly := filepath.Join(directory, "readonly")
	if err := os.Mkdir(readonly, 0o500); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "../consumer-native.exe")
	cmd.Dir = readonly
	cmd.Env = libraryEnvironment(map[string]string{"HOME": readonly, "TMPDIR": readonly, "GOWORK": "off"})
	output, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(output)) != "independent discovery consumer passed" {
		t.Fatalf("read-only independent runtime failed: %v %s", err, output)
	}
	entries, err := os.ReadDir(readonly)
	if err != nil || len(entries) != 0 {
		t.Fatalf("consumer changed its read-only working directory: %v %v", entries, err)
	}
	manifest, err := openFixtureRoot(t, consumer).ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), "replace "+sdkModule+" => "+strconv.Quote(filepath.ToSlash(sdk))) &&
		!strings.Contains(string(manifest), "replace "+sdkModule+" => "+filepath.ToSlash(sdk)) {
		t.Fatal("consumer did not use the isolated SDK source copy")
	}
}
