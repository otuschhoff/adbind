package librarycontract

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSDKPublicNamespaceLayoutAndRetiredImports(t *testing.T) {
	t.Parallel()
	root := libraryRoot(t)
	directory := filepath.Join(root, "ad")
	roles := map[string]string{
		"adclient":           "adclient",
		"addns":              "addns",
		"dns":                "dns",
		"ldap":               "ldap",
		"directory":          "directory",
		"kerberos":           "kerberos",
		"discovery":          "discovery",
		"readrace":           "readrace",
		"discovery/addns":    "addns",
		"kerberos/discovery": "discovery",
		"ldap/gssapi":        "gssapi",
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for _, platform := range []string{"linux", "windows"} {
		command := exec.CommandContext(ctx, "go", "list", "-mod=readonly", "-json", "./...")
		command.Dir = directory
		command.Env = libraryEnvironment(map[string]string{
			"GOOS": platform, "CGO_ENABLED": "0",
			"GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off",
		})
		body, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("namespace graph %s: %v\n%s", platform, err, body)
		}
		packages, err := readPackageStream(body)
		if err != nil {
			t.Fatal(err)
		}
		found := make(map[string]bool)
		for _, pkg := range packages {
			leaf := strings.TrimPrefix(pkg.ImportPath, sdkModule+"/")
			if want, ok := roles[leaf]; ok {
				if pkg.Name != want {
					t.Fatalf("%s: %s package name=%s, want %s", platform, leaf, pkg.Name, want)
				}
				found[leaf] = true
			}
		}
		if len(found) != len(roles) {
			t.Fatalf("%s: incomplete public package layout: %v", platform, found)
		}
	}
	for _, command := range []*exec.Cmd{
		exec.CommandContext(ctx, "go", "list", "-mod=readonly", sdkModule+"/compat/kdc"),
		exec.CommandContext(ctx, "go", "list", "-mod=readonly", sdkModule+"/client"),
		exec.CommandContext(ctx, "go", "list", "-mod=readonly", sdkModule+"/dns/ad"),
		exec.CommandContext(ctx, "go", "list", "-mod=readonly", sdkModule+"/ldapclient"),
		exec.CommandContext(ctx, "go", "list", "-mod=readonly", sdkModule+"/discovery/dnsad"),
		exec.CommandContext(ctx, "go", "list", "-mod=readonly", sdkModule+"/compat/keytab"),
	} {
		importPath := command.Args[len(command.Args)-1]
		leaf := strings.TrimPrefix(importPath, sdkModule+"/")
		if _, err := os.Stat(filepath.Join(directory, filepath.FromSlash(leaf))); !os.IsNotExist(err) {
			t.Fatal("retired package directory retained", leaf, err)
		}
		command.Dir = directory
		command.Env = libraryEnvironment(map[string]string{"GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off"})
		body, err := command.CombinedOutput()
		if err == nil || !strings.Contains(string(body), importPath) {
			t.Fatalf("retired import %s did not fail explicitly: %v\n%s", importPath, err, body)
		}
	}
}
