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
	"github.com/otuschhoff/gokrb5/v9/keytab"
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
	directory, tempDirErr := os.MkdirTemp("", "adbind-combined-qualification-")
	if tempDirErr != nil {
		t.Fatal(tempDirErr)
	}
	t.Cleanup(func() {
		if removeErr := os.RemoveAll(directory); removeErr != nil {
			t.Error(removeErr)
		}
	})
	handoff := openFixtureRoot(t, directory)
	if chmodErr := handoff.Chmod(".", 0o755); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	copyFile := func(source, name string, mode os.FileMode) string {
		t.Helper()
		input := openFixtureRoot(t, filepath.Dir(source))
		body, readErr := input.ReadFile(filepath.Base(source))
		if readErr != nil {
			t.Fatal(readErr)
		}
		defer clear(body)
		if writeErr := handoff.WriteFile(name, body, mode); writeErr != nil {
			t.Fatal(writeErr)
		}
		return filepath.Join(directory, name)
	}
	copyFile(binary, "consumer", 0o555)
	key := copyFile(options.Keytab, "machine.keytab", 0o400)
	certificate := copyFile(ca, "ca.pem", 0o444)
	readonly := filepath.Join(directory, "readonly")
	if mkdirErr := handoff.Mkdir("readonly", 0o555); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "../consumer")
	command.Args = append(command.Args, key, certificate, dns, "--qualify")
	command.Dir = readonly
	command.Env = libraryEnvironment(map[string]string{
		"HOME": readonly, "TMPDIR": readonly, "LOCALAPPDATA": readonly,
		"KRB5_CONFIG": filepath.Join(readonly, "must-not-read"), "KRB5_KTNAME": filepath.Join(readonly, "wrong-keytab"),
		"GOWORK": "off", "GOCOVERDIR": "", "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
	})
	if configureErr := configureCombinedNonRoot(command, key); configureErr != nil {
		t.Fatal(configureErr)
	}
	input, inputErr := command.StdinPipe()
	if inputErr != nil {
		t.Fatal(inputErr)
	}
	output, outputErr := command.StdoutPipe()
	if outputErr != nil {
		t.Fatal(outputErr)
	}
	var diagnostic bytes.Buffer
	command.Stderr = &diagnostic
	if startErr := command.Start(); startErr != nil {
		t.Fatal(startErr)
	}
	waited := false
	defer func() {
		cancel()
		if !waited {
			if waitErr := command.Wait(); waitErr != nil {
				t.Logf("qualification cleanup: %v; %s", waitErr, diagnostic.String())
			}
		}
	}()
	reader := bufio.NewReader(output)
	ready, readyErr := reader.ReadString('\n')
	if readyErr != nil || !strings.HasPrefix(ready, "combined qualification ready uid=") {
		cancel()
		waitErr := command.Wait()
		waited = true
		t.Fatalf("qualification handoff: %v %v %q %s", readyErr, waitErr, ready, diagnostic.String())
	}
	body, readErr := os.ReadFile(options.Keytab)
	if readErr != nil {
		t.Fatal(readErr)
	}
	kt := keytab.New()
	unmarshalErr := kt.Unmarshal(body)
	clear(body)
	if unmarshalErr != nil {
		t.Fatal(unmarshalErr)
	}
	// Keep the fixture's actual machine key unchanged; an unrelated entry
	// makes a real byte-generation replacement without changing KDC secrets.
	if addErr := kt.AddEntry("UNUSED", options.Realm, []byte("synthetic rotation marker"), time.Now(), 1, 18); addErr != nil {
		t.Fatal(addErr)
	}
	replacement, marshalErr := kt.Marshal()
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	next := filepath.Join(directory, "next.keytab")
	replacementDigest := sha256.Sum256(replacement)
	writeErr := handoff.WriteFile("next.keytab", replacement, 0o400)
	clear(replacement)
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	if configureErr := configureCombinedNonRoot(nil, next); configureErr != nil {
		t.Fatal(configureErr)
	}
	if renameErr := handoff.Rename("next.keytab", "machine.keytab"); renameErr != nil {
		t.Fatal(renameErr)
	}
	switched()
	if _, writeErr := fmt.Fprintln(input, "continue"); writeErr != nil {
		t.Fatal(writeErr)
	}
	if closeErr := input.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	result, readErr := io.ReadAll(reader)
	if readErr != nil {
		t.Fatal(readErr)
	}
	waitErr := command.Wait()
	waited = true
	if waitErr != nil || string(result) != "independent combined AD consumer passed\n" || diagnostic.Len() != 0 {
		t.Fatalf("non-root/change qualification: %v %s %s", waitErr, result, diagnostic.String())
	}
	current, keyReadErr := handoff.ReadFile("machine.keytab")
	if keyReadErr != nil || sha256.Sum256(current) != replacementDigest {
		t.Fatal("consumer altered externally provisioned replacement keytab", keyReadErr)
	}
	clear(current)
	entries, directoryReadErr := os.ReadDir(readonly)
	if directoryReadErr != nil || len(entries) != 0 {
		t.Fatal("consumer wrote into its read-only work directory", entries, directoryReadErr)
	}
	t.Log(strings.TrimSpace(ready), "DNS/ticket/raw LDAP/Users/Groups/refresh/keytab replacement/Close passed")
}
