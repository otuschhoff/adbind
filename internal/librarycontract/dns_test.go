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
	t.Parallel()
	testSDKDNSConsumer(t, "dns", sdkModule+"/dns", "independent cache-free DNS consumer passed")
}

func TestSDKIndependentADDNSConsumer(t *testing.T) {
	t.Parallel()
	testSDKDNSConsumer(t, "ad-dns", sdkModule+"/addns", "independent AD-aware cache-free DNS consumer passed")
}

func testSDKDNSConsumer(t *testing.T, name, owner, success string) {
	t.Helper()
	root, directory := libraryRoot(t), t.TempDir()
	sdk, consumer := filepath.Join(directory, "sdk"), filepath.Join(directory, "consumer")
	if err := os.CopyFS(sdk, os.DirFS(filepath.Join(root, "ad"))); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(consumer, os.DirFS(filepath.Join(root, "integration", "library-consumers", name))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	run := func(platform string, command *exec.Cmd) []byte {
		t.Helper()
		command.Dir = consumer
		command.Env = libraryEnvironment(map[string]string{
			"GOWORK": "off", "GOTOOLCHAIN": "local",
			"GOPROXY": "off", "GOOS": platform, "GOARCH": runtime.GOARCH, "CGO_ENABLED": "0",
		})
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("independent DNS %s %v: %v\n%s", platform, command.Args, err, output)
		}
		return output
	}
	run(runtime.GOOS, exec.CommandContext(ctx, "go", "mod", "edit", "-replace="+sdkModule+"=../sdk"))
	run(runtime.GOOS, exec.CommandContext(ctx, "go", "mod", "tidy"))
	for _, platform := range []string{"linux", "windows"} {
		list := exec.CommandContext(ctx, "go", "list", "-mod=readonly", "-deps", "-test", "-json", "./...")
		packages, err := readPackageStream(run(platform, list))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, pkg := range packages {
			found = found || pkg.ImportPath == owner
			if pkg.Module != nil && forbiddenModule(pkg.Module.Path) {
				t.Fatal("DNS consumer imports application module", pkg.Module)
			}
			if err := sdkDependencyError(owner, pkg.ImportPath, false); err != nil {
				t.Fatal(platform, err)
			}
		}
		if !found {
			t.Fatal("consumer did not import the DNS core")
		}
		switch platform {
		case "linux":
			run(platform, exec.CommandContext(ctx, "go", "build", "-trimpath", "-mod=readonly", "-o", "../linux.exe", "."))
		case "windows":
			run(platform, exec.CommandContext(ctx, "go", "build", "-trimpath", "-mod=readonly", "-o", "../windows.exe", "."))
		}
		t.Logf("%s %s DNS compiled closure: %d package nodes", platform, name, len(packages))
	}
	readonly := filepath.Join(directory, "readonly")
	if err := os.Mkdir(readonly, 0o500); err != nil {
		t.Fatal(err)
	}
	const nativePath = "../" + runtime.GOOS + ".exe"
	command := exec.CommandContext(ctx, nativePath)
	command.Dir = readonly
	command.Env = libraryEnvironment(map[string]string{
		"HOME": readonly, "TMPDIR": readonly,
		"LOCALAPPDATA": readonly, "GOWORK": "off", "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
	})
	output, err := command.CombinedOutput()
	if err != nil || strings.TrimSpace(string(output)) != success {
		t.Fatal("private native DNS consumer failed", err, string(output))
	}
	entries, err := os.ReadDir(readonly)
	if err != nil || len(entries) != 0 {
		t.Fatal("DNS consumer wrote host state", err, entries)
	}
}
