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

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/ad/compat/testldap"
)

func TestSDKIndependentProtectedLDAPConsumer(t *testing.T) {
	t.Parallel()
	root, directory := libraryRoot(t), t.TempDir()
	sdk, consumer := filepath.Join(directory, "sdk"), filepath.Join(directory, "consumer")
	if err := os.CopyFS(sdk, os.DirFS(filepath.Join(root, "ad"))); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(consumer, os.DirFS(filepath.Join(root, "integration", "library-consumers", "ldap"))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	run := func(platform string, arguments ...string) []byte {
		t.Helper()
		command := exec.CommandContext(ctx, "go", arguments...)
		command.Dir = consumer
		command.Env = libraryEnvironment(map[string]string{"GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off", "GOOS": platform, "GOARCH": runtime.GOARCH, "CGO_ENABLED": "0"})
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("independent LDAP %s %v: %v\n%s", platform, arguments, err, output)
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
			found = found || pkg.ImportPath == sdkModule+"/ldap"
			if pkg.Module != nil && forbiddenModule(pkg.Module.Path) {
				t.Fatal("LDAP consumer imported daemon module", pkg.Module)
			}
			if pkg.Module != nil && pkg.Module.Path == "github.com/go-ldap/ldap/v3" {
				if pkg.Module.Version != canonicalLDAPVersion || pkg.Module.Replace != nil {
					t.Fatal("consumer required copied LDAP replacement", pkg.Module)
				}
			}
			for _, prefix := range []string{"github.com/otuschhoff/gokrb5", "github.com/jcmturner/gokrb5", sdkModule + "/discovery", sdkModule + "/kerberos", sdkModule + "/adclient"} {
				if within(pkg.ImportPath, prefix) {
					t.Fatal("LDAP consumer pulled optional feature", pkg.ImportPath)
				}
			}
		}
		if !found {
			t.Fatal("consumer did not import protected LDAP")
		}
	}
	native := filepath.Join(directory, "consumer-native.exe")
	run(runtime.GOOS, "build", "-trimpath", "-mod=readonly", "-o", native, ".")
	run("windows", "build", "-trimpath", "-mod=readonly", "-o", filepath.Join(directory, "consumer-windows.exe"), ".")
	fixture := testldap.New(t, func(request *ber.Packet) ([][]byte, error) {
		id, err := testldap.RequestID(request)
		if err != nil {
			return nil, err
		}
		filter := string(request.Children[1].Children[6].Bytes())
		attributes := map[string][]string{"mail": {"alice@example.test"}}
		controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
		controls.AppendChild(ldap.NewControlPaging(0).Encode())
		entry := testldap.Entry(id, "CN=alice,DC=example,DC=test", attributes)
		rows := [][]byte{entry}
		switch {
		case strings.Contains(filter, "missingmail"):
			rows = [][]byte{testldap.Entry(id, "CN=alice,DC=example,DC=test", nil)}
		case strings.Contains(filter, "missing"):
			rows = nil
		case strings.Contains(filter, "duplicate"):
			rows = append(rows, entry)
		case strings.Contains(filter, "multimail"):
			rows = [][]byte{testldap.Entry(id, "CN=alice,DC=example,DC=test", map[string][]string{"mail": {"one@example.test", "two@example.test"}})}
		case strings.Contains(filter, "interrupted"):
			return [][]byte{entry, testldap.Done(id, ldap.LDAPResultUnavailable, controls)}, nil
		}
		return append(rows, testldap.Done(id, 0, controls)), nil
	})
	address := fixture.Listen()
	ca := filepath.Join(directory, "ca.pem")
	if err := os.WriteFile(ca, fixture.CA, 0o600); err != nil {
		t.Fatal(err)
	}
	readonly := filepath.Join(directory, "readonly")
	if err := os.Mkdir(readonly, 0o500); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, native, ca, address)
	command.Dir = readonly
	command.Env = libraryEnvironment(map[string]string{"HOME": readonly, "TMPDIR": readonly, "GOWORK": "off"})
	output, err := command.CombinedOutput()
	if err != nil || strings.TrimSpace(string(output)) != "independent protected LDAP consumer passed" {
		t.Fatalf("read-only LDAP runtime: %v\n%s", err, output)
	}
	entries, err := os.ReadDir(readonly)
	if err != nil || len(entries) != 0 {
		t.Fatal("consumer wrote working directory", entries, err)
	}
}
