package librarycontract

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sdkModule = "github.com/otuschhoff/adbind/ad"

func within(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func forbiddenModule(path string) bool {
	for _, prefix := range []string{
		"github.com/otuschhoff/adbind", "github.com/spf13/cobra", "github.com/spf13/pflag",
		"go.etcd.io/bbolt", "github.com/godbus/dbus", "github.com/coreos/go-systemd",
		"github.com/kardianos/service", "gopkg.in/yaml.v2", "gopkg.in/yaml.v3", "go.yaml.in/yaml",
		"github.com/go-ldap/ldap",
	} {
		if within(path, prefix) && !within(path, sdkModule) {
			return true
		}
	}
	return false
}

func sdkDependencyError(path, dependency string, testVariant bool) error {
	for _, prefix := range []string{"pkg", "cmd", "internal"} {
		if within(dependency, "github.com/otuschhoff/adbind/"+prefix) {
			return fmt.Errorf("%s imports application dependency %s", path, dependency)
		}
	}
	if testVariant {
		return nil
	}
	leaf := strings.TrimPrefix(path, sdkModule+"/")
	var forbidden []string
	ldap := []string{"github.com/go-ldap/ldap", "github.com/otuschhoff/ldap", sdkModule + "/ldap"}
	kerberos := []string{"github.com/jcmturner/gokrb5", "github.com/otuschhoff/gokrb5", sdkModule + "/kerberos"}
	switch {
	case within(leaf, "addns"):
		forbidden = append(forbidden, ldap...)
		forbidden = append(forbidden, kerberos...)
		forbidden = append(forbidden, sdkModule+"/directory", sdkModule+"/adclient", sdkModule+"/compat")
	case within(leaf, "dns"):
		forbidden = append(forbidden, ldap...)
		forbidden = append(forbidden, kerberos...)
		forbidden = append(forbidden, sdkModule+"/discovery", sdkModule+"/directory", sdkModule+"/adclient",
			sdkModule+"/internal/dnsclient", sdkModule+"/compat", sdkModule+"/addns")
	case within(leaf, "internal"), within(leaf, "observe"), within(leaf, "compat"), within(leaf, "readrace"):
		forbidden = []string{sdkModule + "/discovery", sdkModule + "/kerberos", sdkModule + "/ldap", sdkModule + "/directory", sdkModule + "/adclient"}
	case within(leaf, "discovery"):
		forbidden = append(forbidden, ldap...)
		forbidden = append(forbidden, kerberos...)
		forbidden = append(forbidden, sdkModule+"/directory", sdkModule+"/adclient")
		if leaf == "discovery" {
			forbidden = append(forbidden, sdkModule+"/discovery/netlogon")
		}
	case within(leaf, "kerberos/discovery"):
		forbidden = append(forbidden, ldap...)
		forbidden = append(forbidden, sdkModule+"/directory", sdkModule+"/adclient")
	case within(leaf, "kerberos"):
		forbidden = append(forbidden, ldap...)
		forbidden = append(forbidden, sdkModule+"/discovery", sdkModule+"/directory", sdkModule+"/adclient", sdkModule+"/kerberos/discovery")
	case within(leaf, "ldap/gssapi"):
		forbidden = []string{sdkModule + "/discovery", sdkModule + "/directory", sdkModule + "/adclient"}
	case within(leaf, "ldap"):
		forbidden = append(forbidden, kerberos...)
		forbidden = append(forbidden, sdkModule+"/discovery", sdkModule+"/directory", sdkModule+"/adclient", sdkModule+"/ldap/gssapi")
	case within(leaf, "directory"):
		forbidden = append(forbidden, kerberos...)
		forbidden = append(forbidden, sdkModule+"/discovery", sdkModule+"/adclient")
	case leaf == "gpo", within(leaf, "dfs"):
		forbidden = append(forbidden, kerberos...)
		forbidden = append(forbidden, "github.com/oiweiwei/go-smb2.fork", sdkModule+"/discovery", sdkModule+"/adclient")
	}
	for _, prefix := range forbidden {
		if within(dependency, prefix) {
			return fmt.Errorf("%s violates its SDK leaf boundary through %s", path, dependency)
		}
	}
	return nil
}

func TestSDKBoundaryRejectionControls(t *testing.T) {
	for _, test := range []struct {
		owner, dependency string
		variant, reject   bool
	}{
		{"dns", sdkModule + "/internal/dnsclient", false, true},
		{"dns", sdkModule + "/discovery", false, true},
		{"dns", sdkModule + "/kerberos", false, true},
		{"dns", sdkModule + "/internal/dnswire", false, false},
		{"addns/internal/topology", sdkModule + "/discovery", false, false},
		{"addns/internal/topology", sdkModule + "/dns", false, false},
		{"addns/internal/topology", sdkModule + "/ldap", false, true},
		{"addns/internal/topology", sdkModule + "/kerberos", false, true},
		{"addns", sdkModule + "/discovery", false, false},
		{"addns", sdkModule + "/ldap", false, true},
		{"addns", sdkModule + "/kerberos", false, true},
		{"dns", sdkModule + "/addns/internal/topology", false, true},
		{"discovery", "github.com/otuschhoff/adbind/pkg/dns", false, true},
		{"internal/flight", "github.com/otuschhoff/adbind/internal/ldaptest", true, true},
		{"discovery", "github.com/go-ldap/ldap/v3", false, true},
		{"discovery/netlogon", "github.com/otuschhoff/gokrb5/v9/client", false, true},
		{"discovery", sdkModule + "/discovery/netlogon", false, true},
		{"kerberos", sdkModule + "/kerberos/discovery", false, true},
		{"kerberos/internal/cache", "github.com/go-ldap/ldap/v3", false, true},
		{"kerberos/discovery", sdkModule + "/ldap", false, true},
		{"ldap", sdkModule + "/ldap/gssapi", false, true},
		{"ldap/internal/session", sdkModule + "/kerberos", false, true},
		{"ldap/gssapi", sdkModule + "/discovery", false, true},
		{"directory", sdkModule + "/discovery", false, true},
		{"internal/flight", sdkModule + "/adclient", false, true},
		{"readrace", sdkModule + "/adclient", false, true},
		{"readrace", sdkModule + "/ldap", false, true},
		{"gpo", "github.com/oiweiwei/go-smb2.fork", false, true},
		{"gpo", sdkModule + "/kerberos", false, true},
		{"gpo", sdkModule + "/adclient", false, true},
		{"gpo/smb", "github.com/oiweiwei/go-smb2.fork", false, false},
		{"dfs", "github.com/oiweiwei/go-smb2.fork", false, true},
		{"dfs", sdkModule + "/kerberos", false, true},
		{"dfs", sdkModule + "/adclient", false, true},
		{"ldap/gssapi", sdkModule + "/kerberos", false, false},
		{"kerberos/discovery", sdkModule + "/discovery", false, false},
		{"discovery", "github.com/go-ldap/ldap/v3", true, false},
		{"internal/flight", sdkModule + "/observe", false, false},
	} {
		if err := sdkDependencyError(sdkModule+"/"+test.owner, test.dependency, test.variant); (err != nil) != test.reject {
			t.Fatal("boundary rejection control failed", test, err)
		}
	}
	for _, path := range []string{"github.com/otuschhoff/adbind", "go.etcd.io/bbolt", "github.com/spf13/cobra", "github.com/go-ldap/ldap/v3", "github.com/godbus/dbus/v5", "gopkg.in/yaml.v3", "github.com/coreos/go-systemd/v22"} {
		if !forbiddenModule(path) {
			t.Fatal("forbidden SDK module accepted", path)
		}
	}
	for _, path := range []string{sdkModule, "golang.org/x/sys", "github.com/otuschhoff/ldap/v3"} {
		if forbiddenModule(path) {
			t.Fatal("permitted SDK module rejected", path)
		}
	}
}

func TestSDKIndependentModuleAndPlatformGraphs(t *testing.T) {
	t.Parallel()
	directory := filepath.Join(libraryRoot(t), "ad")
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	run := func(platform string, cmd *exec.Cmd) []byte {
		t.Helper()
		cmd.Dir = directory
		cmd.Env = libraryEnvironment(map[string]string{
			"GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off",
			"GOOS": platform, "GOARCH": "amd64", "CGO_ENABLED": "0",
		})
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("independent SDK %s %v failed: %v\n%s", platform, cmd.Args, err, output)
		}
		return output
	}
	var manifest struct {
		Module    struct{ Path string }
		Go        string
		Toolchain string
		Require   []struct{ Path, Version string }
		Replace   []json.RawMessage
	}
	if err := json.Unmarshal(run("linux", exec.CommandContext(ctx, "go", "mod", "edit", "-json")), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Module.Path != sdkModule || manifest.Go != "1.26.12" || (manifest.Toolchain != "" && manifest.Toolchain != "go1.26.12") || len(manifest.Replace) != 0 {
		t.Fatal("SDK module identity, toolchain or replacement contract changed", manifest)
	}
	for _, dependency := range manifest.Require {
		if forbiddenModule(dependency.Path) {
			t.Fatal("SDK manifest requires an application/fork module", dependency)
		}
		if dependency.Path == "github.com/go-ldap/ldap/v3" && dependency.Version != canonicalLDAPVersion {
			t.Fatal("SDK must use the L0 canonical LDAP selection", dependency)
		}
	}
	for _, platform := range []string{"linux", "windows"} {
		list := exec.CommandContext(ctx, "go", "list", "-mod=readonly", "-deps", "-test", "-json", "./...")
		packages, err := readPackageStream(run(platform, list))
		if err != nil {
			t.Fatal(err)
		}
		selected := 0
		for _, pkg := range packages {
			if pkg.Module != nil && forbiddenModule(pkg.Module.Path) {
				t.Fatal("SDK graph contains a forbidden module", platform, pkg.ImportPath, pkg.Module)
			}
			if !within(pkg.ImportPath, sdkModule) {
				continue
			}
			selected++
			for _, dependency := range pkg.Deps {
				if err := sdkDependencyError(pkg.ImportPath, dependency, pkg.ForTest != "" || strings.HasSuffix(pkg.ImportPath, ".test")); err != nil {
					t.Fatal(platform, err)
				}
			}
		}
		if selected == 0 {
			t.Fatal("absent SDK cannot satisfy a dependency gate", platform)
		}
		t.Logf("%s independent SDK graph: %d package/test nodes", platform, selected)
	}
}

func TestSDKMaintainedGateWiring(t *testing.T) {
	root := libraryRoot(t)
	tree := openFixtureRoot(t, root)
	makefile, err := tree.ReadFile("Makefile")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"check: check-core lint-report",
		"check-core: quality resources query-support build test vet race shuffle sdk-check-core " +
			"sdk-dns-consumer-check sdk-combined-consumer-check",
		"quality: format tidy lint golangci sdk-quality",
		"SDK_GO := env GOWORK=off $(GO) -C ad",
		"sdk-check: sdk-check-core sdk-lint-report",
		"sdk-check-core: sdk-quality sdk-build sdk-test sdk-vet sdk-race sdk-shuffle",
		"sdk-quality: sdk-format sdk-tidy sdk-lint sdk-golangci",
		"sdk-combined-consumer-check: sdk-quality",
		"-C integration/library-consumers/combined mod tidy -diff",
		"-C integration/library-consumers/combined test -race -short -shuffle=on -count=3 -timeout=120s ./...",
		"$(SDK_GO) build ./...", "$(SDK_GO) vet ./...",
		"$(SDK_GO) test -short -count=1 -timeout=120s ./...",
		"$(SDK_GO) test -race -short -shuffle=1789043125467111301 -count=2 -timeout=120s ./...",
		"$(SDK_GO) test -race -short -shuffle=1789043125432650147 -count=2 -timeout=120s ./...",
		"$(SDK_GO) test -race -short -shuffle=on -count=3 -timeout=120s ./...",
		"--config=../.golangci.yml ./...",
	} {
		if !strings.Contains(string(makefile), required) {
			t.Fatal("maintained SDK gate missing", required)
		}
	}
	body, err := tree.ReadFile(filepath.Join(".github", "workflows", "check.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"go -C ad mod download", "go -C ad mod verify", "go -C ad build ./...",
		"go -C ad mod tidy -diff", "Push-Location ad", "--config=../.golangci.yml ./...",
		"go -C ad test -short -count=1 -timeout=120s ./...", "go -C ad vet ./...",
		"go -C ad test -race -short -shuffle=1789043125467111301 -count=2 -timeout=240s ./...",
		"go -C ad test -race -short -shuffle=1789043125432650147 -count=2 -timeout=240s ./...",
		"go -C ad test -race -short -shuffle=on -count=3 -timeout=360s ./...",
	} {
		if !strings.Contains(string(body), required) {
			t.Fatal("native Windows SDK gate missing", required)
		}
	}
}
