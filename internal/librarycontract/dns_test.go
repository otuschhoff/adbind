package librarycontract

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSDKIndependentDNSConsumer(t *testing.T) {
	root, directory := libraryRoot(t), t.TempDir()
	sdk, consumer := filepath.Join(directory, "sdk"), filepath.Join(directory, "consumer")
	if err := os.CopyFS(sdk, os.DirFS(filepath.Join(root, "ad"))); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(consumer, os.DirFS(filepath.Join(root, "integration", "library-consumers", "dns"))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	run := func(platform string, arguments ...string) []byte {
		t.Helper()
		command := exec.CommandContext(ctx, "go", arguments...)
		command.Dir = consumer
		command.Env = libraryEnvironment(map[string]string{"GOWORK": "off", "GOTOOLCHAIN": "local",
			"GOPROXY": "off", "GOOS": platform, "GOARCH": runtime.GOARCH, "CGO_ENABLED": "0"})
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("independent DNS %s %v: %v\n%s", platform, arguments, err, output)
		}
		return output
	}
	run(runtime.GOOS, "mod", "edit", "-replace="+sdkModule+"="+filepath.ToSlash(sdk))
	run(runtime.GOOS, "mod", "tidy")
	for _, platform := range []string{"linux", "windows"} {
		packages, err := readPackageStream(run(platform, "list", "-mod=readonly", "-deps", "-test", "-json", "./..."))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, pkg := range packages {
			found = found || pkg.ImportPath == sdkModule+"/dns"
			if pkg.Module != nil && forbiddenModule(pkg.Module.Path) {
				t.Fatal("DNS consumer imports application module", pkg.Module)
			}
			if err := sdkDependencyError(sdkModule+"/dns", pkg.ImportPath, false); err != nil {
				t.Fatal(platform, err)
			}
		}
		if !found {
			t.Fatal("consumer did not import the DNS core")
		}
		run(platform, "build", "-mod=readonly", "-o", filepath.Join(directory, platform+".exe"), ".")
		t.Logf("%s DNS core compiled closure: %d package nodes", platform, len(packages))
	}
	native := filepath.Join(directory, runtime.GOOS+".exe")
	readonly := filepath.Join(directory, "readonly")
	if err := os.Mkdir(readonly, 0500); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, native)
	command.Dir = readonly
	command.Env = libraryEnvironment(map[string]string{"HOME": readonly, "TMPDIR": readonly,
		"LOCALAPPDATA": readonly, "GOWORK": "off", "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1"})
	output, err := command.CombinedOutput()
	if err != nil || strings.TrimSpace(string(output)) != "independent cache-free DNS consumer passed" {
		t.Fatal("private native DNS consumer failed", err, string(output))
	}
	entries, err := os.ReadDir(readonly)
	if err != nil || len(entries) != 0 {
		t.Fatal("DNS consumer wrote host state", err, entries)
	}
}
