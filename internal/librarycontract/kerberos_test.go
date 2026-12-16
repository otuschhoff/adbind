package librarycontract

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/kdctest"
	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func consumerKDC(t *testing.T, path, realm string) string {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry("mailer", realm, []byte("synthetic consumer secret"), time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	encoded, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(path, encoded, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	clear(encoded)
	key, _, err := kt.GetEncryptionKey(types.NewPrincipalName(1, "mailer"), realm, 1, 18)
	if err != nil {
		t.Fatal(err)
	}
	listener, packet := nettest.ListenPair(t)
	if listener == nil || packet == nil {
		t.Fatal("paired KDC fixture reservation returned a nil socket")
	}
	var workers sync.WaitGroup
	workers.Go(func() {
		buffer := make([]byte, 65535)
		for {
			count, address, err := packet.ReadFromUDP(buffer)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				return
			}
			reply, err := kdctest.Reply(
				buffer[:count],
				key,
				types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{19}, 32)},
				time.Hour,
			)
			if err != nil {
				t.Error(err)
				return
			}
			if count, err := packet.WriteToUDP(reply, address); err != nil || count != len(reply) {
				t.Error("consumer KDC reply", count, err)
				return
			}
		}
	})
	// Deliberately refuse TCP after binding both transports: the successful
	// consumer must use the private UDP fixture rather than any ambient KDC.
	workers.Go(func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			if err := connection.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	t.Cleanup(func() {
		for _, socket := range []io.Closer{listener, packet} {
			if err := socket.Close(); err != nil {
				t.Error(err)
			}
		}
		workers.Wait()
	})
	return listener.Addr().String()
}

func TestSDKIndependentKerberosConsumer(t *testing.T) {
	t.Parallel()
	root, directory := libraryRoot(t), t.TempDir()
	sdk, consumer := filepath.Join(directory, "sdk"), filepath.Join(directory, "consumer")
	if err := os.CopyFS(sdk, os.DirFS(filepath.Join(root, "ad"))); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(consumer, os.DirFS(filepath.Join(root, "integration", "library-consumers", "kerberos"))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	run := func(platform string, command *exec.Cmd) []byte {
		t.Helper()
		command.Dir = consumer
		command.Env = libraryEnvironment(map[string]string{
			"GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off",
			"GOOS": platform, "GOARCH": runtime.GOARCH, "CGO_ENABLED": "0",
		})
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("independent Kerberos %s %v: %v\n%s", platform, command.Args, err, output)
		}
		return output
	}
	run("linux", exec.CommandContext(ctx, "go", "mod", "edit", "-replace="+sdkModule+"=../sdk"))
	run("linux", exec.CommandContext(ctx, "go", "mod", "tidy"))
	for _, platform := range []string{"linux", "windows"} {
		list := exec.CommandContext(ctx, "go", "list", "-mod=readonly", "-deps", "-test", "-json", "./...")
		packages, err := readPackageStream(run(platform, list))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, pkg := range packages {
			found = found || pkg.ImportPath == sdkModule+"/kerberos"
			if pkg.Module != nil && forbiddenModule(pkg.Module.Path) {
				t.Fatal("Kerberos consumer imported daemon module", pkg.Module)
			}
			for _, prefix := range []string{"github.com/go-ldap/ldap", sdkModule + "/discovery", sdkModule + "/ldap", sdkModule + "/adclient"} {
				if within(pkg.ImportPath, prefix) {
					t.Fatal("Kerberos consumer pulled an optional feature", pkg.ImportPath)
				}
			}
		}
		if !found {
			t.Fatal("consumer did not import Kerberos")
		}
	}
	run(runtime.GOOS, exec.CommandContext(ctx, "go", "build", "-trimpath", "-mod=readonly", "-o", "../consumer-native.exe", "."))
	run("windows", exec.CommandContext(ctx, "go", "build", "-trimpath", "-mod=readonly", "-o", "../consumer-windows.exe", "."))
	first, second := filepath.Join(directory, "first.keytab"), filepath.Join(directory, "second.keytab")
	firstKDC, secondKDC := consumerKDC(t, first, "EXAMPLE.TEST"), consumerKDC(t, second, "OTHER.TEST")
	readonly := filepath.Join(directory, "readonly")
	if err := os.Mkdir(readonly, 0o500); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, "../consumer-native.exe")
	command.Args = append(command.Args, first, second, firstKDC, secondKDC)
	command.Dir = readonly
	command.Env = libraryEnvironment(map[string]string{"HOME": readonly, "TMPDIR": readonly, "GOWORK": "off"})
	output, err := command.CombinedOutput()
	if err != nil || strings.TrimSpace(string(output)) != "independent Kerberos consumer passed" {
		t.Fatalf("read-only independent Kerberos failed: %v\n%s", err, output)
	}
	entries, err := os.ReadDir(readonly)
	if err != nil || len(entries) != 0 {
		t.Fatal("consumer wrote its working directory", entries, err)
	}
}
