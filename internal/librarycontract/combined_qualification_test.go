package librarycontract

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

func qualifyCombinedReplacementRuntime(t *testing.T, binary string, options adclient.KeytabOptions, machine *ldaptest.Machine) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Log("explicit non-root/change qualification is Linux-only")
		return
	}
	resolver, ok := options.Discovery.Resolver.(combinedResolver)
	if !ok {
		t.Fatal("unexpected initial resolver")
	}
	second, secondMachine := combinedFixtureHost(t, "DC=example,DC=test", "dc2.example.test")
	secondResolver, ok := second.Discovery.Resolver.(combinedResolver)
	if !ok {
		t.Fatal("unexpected replacement resolver")
	}
	var current atomic.Pointer[combinedResolver]
	current.Store(&resolver)
	dns := combinedDNSState(t, func() combinedResolver { return *current.Load() })
	ca := filepath.Join(t.TempDir(), "qualified-ca.pem")
	if err := os.WriteFile(ca, append(append([]byte(nil), machine.CAPEM...), secondMachine.CAPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	qualifyCombinedConsumer(t, binary, options, ca, dns, func() { current.Store(&secondResolver) })
	if secondMachine.ASRequests.Load() == 0 || secondMachine.TLSMachines.Load() == 0 {
		t.Fatal("replacement KDC/LDAP peers were not actually used")
	}
}

// Both copied-source and replacement-free archived executables use this same
// external fixture handoff. The application never writes its keytab or trust.
func qualifyCombinedConsumer(t *testing.T, binary string, options adclient.KeytabOptions, ca, dns string, switched func()) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Log("explicit non-root/change qualification is Linux-only")
		return
	}
	directory, err := os.MkdirTemp("", "adbind-combined-qualification-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Error(err)
		}
	})
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	copyFile := func(source, name string, mode os.FileMode) string {
		t.Helper()
		body, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(body)
		destination := filepath.Join(directory, name)
		if err := os.WriteFile(destination, body, mode); err != nil {
			t.Fatal(err)
		}
		return destination
	}
	executable := copyFile(binary, "consumer", 0o555)
	key := copyFile(options.Keytab, "machine.keytab", 0o400)
	certificate := copyFile(ca, "ca.pem", 0o444)
	readonly := filepath.Join(directory, "readonly")
	if err := os.Mkdir(readonly, 0o555); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable, key, certificate, dns, "--qualify")
	command.Dir = readonly
	command.Env = libraryEnvironment(map[string]string{
		"HOME": readonly, "TMPDIR": readonly, "LOCALAPPDATA": readonly,
		"KRB5_CONFIG": filepath.Join(readonly, "must-not-read"), "KRB5_KTNAME": filepath.Join(readonly, "wrong-keytab"),
		"GOWORK": "off", "GOCOVERDIR": "", "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
	})
	if err := configureCombinedNonRoot(command, key); err != nil {
		t.Fatal(err)
	}
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var diagnostic bytes.Buffer
	command.Stderr = &diagnostic
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		cancel()
		if !waited {
			if err := command.Wait(); err != nil {
				t.Logf("qualification cleanup: %v; %s", err, diagnostic.String())
			}
		}
	}()
	reader := bufio.NewReader(output)
	ready, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(ready, "combined qualification ready uid=") {
		cancel()
		waitErr := command.Wait()
		waited = true
		t.Fatalf("qualification handoff: %v %v %q %s", err, waitErr, ready, diagnostic.String())
	}
	body, err := os.ReadFile(options.Keytab)
	if err != nil {
		t.Fatal(err)
	}
	kt := keytab.New()
	err = kt.Unmarshal(body)
	clear(body)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the fixture's actual machine key unchanged; an unrelated entry
	// makes a real byte-generation replacement without changing KDC secrets.
	if err := kt.AddEntry("UNUSED", options.Realm, "synthetic rotation marker", time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	replacement, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(directory, "next.keytab")
	replacementDigest := sha256.Sum256(replacement)
	err = os.WriteFile(next, replacement, 0o400)
	clear(replacement)
	if err != nil {
		t.Fatal(err)
	}
	if err := configureCombinedNonRoot(nil, next); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, key); err != nil {
		t.Fatal(err)
	}
	switched()
	if _, err := fmt.Fprintln(input, "continue"); err != nil {
		t.Fatal(err)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	result, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	err = command.Wait()
	waited = true
	if err != nil || string(result) != "independent combined AD consumer passed\n" || diagnostic.Len() != 0 {
		t.Fatalf("non-root/change qualification: %v %s %s", err, result, diagnostic.String())
	}
	current, err := os.ReadFile(key)
	if err != nil || sha256.Sum256(current) != replacementDigest {
		t.Fatal("consumer altered externally provisioned replacement keytab", err)
	}
	clear(current)
	entries, err := os.ReadDir(readonly)
	if err != nil || len(entries) != 0 {
		t.Fatal("consumer wrote into its read-only work directory", entries, err)
	}
	t.Log(strings.TrimSpace(ready), "DNS/ticket/raw LDAP/Users/Groups/refresh/keytab replacement/Close passed")
}
