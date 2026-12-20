// Package adbind verifies the Windows native foreground service command.
package adbind

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/internal/winfixture"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"github.com/otuschhoff/adbind/pkg/windowsservice"
	"github.com/otuschhoff/ldap/v3"
)

var (
	foregroundBinary = flag.String("w16-binary", "", "Absolute local path to the approved clean-package adbind.exe build")
	foregroundKeytab = flag.String("w16-keytab", "", "Protected task-owned temporary lab.keytab")
	foregroundDomain = flag.String("w16-domain", "", "Explicit approved read-only AD domain")
	foregroundPrefix = flag.String("qualification-prefix", "adbind-w16-", "Isolated instance prefix: adbind-w16- or adbind-w17-")
)

func TestW16NativeForegroundTrafficReloadAndCtrlC(t *testing.T) {
	if *foregroundBinary == "" || *foregroundKeytab == "" || *foregroundDomain == "" {
		t.Skip("explicit isolated W16 clean-package/read-only AD consent required")
	}
	if *foregroundPrefix != "adbind-w16-" && *foregroundPrefix != "adbind-w17-" {
		t.Fatal("unsupported isolated qualification prefix")
	}
	binary := *foregroundBinary
	if err := winfixture.Executable(binary, "adbind"); err != nil {
		t.Fatal(err)
	}
	if filepath.Base(*foregroundKeytab) != "lab.keytab" || !strings.HasPrefix(filepath.Base(filepath.Dir(*foregroundKeytab)), *foregroundPrefix) {
		t.Fatal("qualification requires a protected task-owned credential copy")
	}
	var unique [8]byte
	if _, err := rand.Read(unique[:]); err != nil {
		t.Fatal(err)
	}
	name := *foregroundPrefix + "fg-" + hex.EncodeToString(unique[:])
	root := filepath.Join(t.TempDir(), "private")
	if err := windowsplatform.PreparePrivateDirectory(root); err != nil {
		t.Fatal(err)
	}
	configPath, state := filepath.Join(root, "config.yaml"), filepath.Join(root, "state")
	for _, operand := range []string{configPath, state} {
		if err := winfixture.LocalPath(operand); err != nil {
			t.Fatal(err)
		}
	}
	ports := make([]int, 3)
	for index := range ports {
		reserve, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address, ok := reserve.Addr().(*net.TCPAddr)
		if !ok {
			t.Fatal("reservation has unexpected address type")
		}
		ports[index] = address.Port
		if err := reserve.Close(); err != nil {
			t.Errorf("close reservation: %v", err)
		}
	}
	writeConfig := func(ldapPort int, cache bool) {
		t.Helper()
		body := fmt.Sprintf("runtime: {profile: windows_proxy}\ndomain: {dns_domain: '%s'}\nkerberos: {keytab: '%s'}\n"+
			"ldap: {use_tls: false, protection: gss_seal}\nlisteners:\n  dns: {port: %d}\n  kerberos: {port: %d}\n  ldap: {port: %d}\n"+
			"ldap_proxy: {cache_enabled: %t}\nlogging:\n  eventlog: {enabled: false}\n  file: {enabled: true, path: '%s'}\n",
			*foregroundDomain, *foregroundKeytab, ports[0], ports[1], ldapPort, cache, filepath.Join(root, "logs", "events.jsonl"))
		if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig(ports[2], true)
	held, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", ports[2]))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := held.Close(); closeErr != nil {
			t.Errorf("close held connection: %v", closeErr)
		}
	}()
	output, err := os.CreateTemp(root, "console-*.log")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := output.Close(); closeErr != nil {
			t.Errorf("close output: %v", closeErr)
		}
	}()
	foregroundCommand := func(ctx context.Context) *exec.Cmd {
		// #nosec G204 -- Approved local adbind build, validated fixture paths and a generated qualification name.
		return exec.CommandContext(ctx, binary, "--config", configPath, "--state-dir", state, "--name", name, "--verify-credentials")
	}
	child := foregroundCommand(context.Background())
	child.Stdout, child.Stderr = output, output
	child.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE}
	if childStartErr := child.Start(); childStartErr != nil {
		t.Fatal(childStartErr)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	finished := false
	defer func() {
		if !finished {
			if processKillErr := child.Process.Kill(); processKillErr != nil {
				t.Error(processKillErr)
			}
			if waitErr := <-done; waitErr != nil {
				t.Logf("foreground process exited during forced cleanup: %v", waitErr)
			}
		}
	}()
	pid := int64(child.Process.Pid)
	var expectedPID uint32
	if pid > 0 && pid <= math.MaxUint32 {
		expectedPID = uint32(pid)
	} else {
		t.Fatalf("foreground child PID out of range: %d", pid)
	}
	waitStatus := func(timeout time.Duration, predicate func(windowsservice.Status) bool) windowsservice.Status {
		t.Helper()
		deadline := time.Now().Add(timeout)
		var last windowsservice.Status
		var lastError error
		for time.Now().Before(deadline) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			response, windowsserviceCallErr := windowsservice.Call(ctx, name, expectedPID, windowsservice.Request{SchemaVersion: 1, Operation: "status"})
			cancel()
			lastError = windowsserviceCallErr
			if windowsserviceCallErr == nil && response.OK && response.Status != nil {
				last = *response.Status
				if predicate(last) {
					return last
				}
			}
			select {
			case doneErr := <-done:
				finished = true
				body, readErr := os.ReadFile(output.Name())
				t.Fatalf("foreground exited unexpectedly: %v; diagnostics=%s; read=%v", doneErr, body, readErr)
			default:
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("native status deadline: status=%+v; error=%v", last, lastError)
		return last
	}
	degraded := waitStatus(30*time.Second, func(status windowsservice.Status) bool {
		bound := 0
		for _, endpoint := range status.Listeners {
			if endpoint.State == "bound" {
				bound++
			}
		}
		return status.ProcessState == "running" && status.Readiness == "degraded" && bound == 4
	})
	if degraded.Policy == nil || degraded.Policy.Protection != "gss_seal" || degraded.Revision != 1 || degraded.LDAPMetrics == nil {
		t.Fatal("foreground omitted actual effective policy/metrics", degraded)
	}
	bound, failedLDAP := 0, false
	for _, endpoint := range degraded.Listeners {
		if endpoint.State == "bound" {
			bound++
		}
		failedLDAP = failedLDAP || endpoint.Service == "ldap" && endpoint.State != "bound"
	}
	if bound != 4 || !failedLDAP {
		t.Fatal("LDAP conflict disrupted independent DNS/Kerberos listeners", degraded.Listeners)
	}
	if heldCloseErr := held.Close(); heldCloseErr != nil {
		t.Fatal(heldCloseErr)
	}
	waitStatus(9*time.Second, func(status windowsservice.Status) bool { return status.Readiness == "ready" })
	duplicateCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	duplicate := foregroundCommand(duplicateCtx)
	message, duplicateErr := duplicate.CombinedOutput()
	cancel()
	if duplicateErr == nil || !strings.Contains(string(message), "another adbind process owns") {
		t.Fatal("foreground duplicate accepted", duplicateErr, string(message))
	}
	client, err := ldap.DialURL(fmt.Sprintf("ldap://127.0.0.1:%d", ports[2]))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			t.Logf("close initial LDAP connection: %v", closeErr)
		}
	}()
	client.SetTimeout(5 * time.Second)
	base := "DC=" + strings.Join(strings.Split(strings.TrimSuffix(*foregroundDomain, "."), "."), ",DC=")
	request := ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 3, false, "(objectClass=*)", []string{"objectClass"}, nil)
	for range 3 {
		result, clientSearchErr := client.Search(request)
		if clientSearchErr != nil || len(result.Entries) != 1 {
			t.Fatal("unbound local/protected upstream LDAP query failed", result, clientSearchErr)
		}
	}
	waitStatus(time.Second, func(status windowsservice.Status) bool {
		return status.LDAPMetrics != nil && status.LDAPMetrics.Cache.Hits >= 2
	})
	writeConfig(ports[2]+1, true)
	rejected := waitStatus(5*time.Second, func(status windowsservice.Status) bool { return status.ReloadFailed })
	if rejected.Revision != 1 || rejected.Readiness != "ready" {
		t.Fatal("restart-only rejection replaced active policy", rejected)
	}
	if _, clientSearchErr := client.Search(request); clientSearchErr != nil {
		t.Fatal("rejected reload interrupted the active connection", clientSearchErr)
	}
	writeConfig(ports[2], false)
	published := waitStatus(25*time.Second, func(status windowsservice.Status) bool { return status.Revision == 2 && !status.ReloadFailed })
	if published.Policy == nil || published.Policy.QueryCache {
		t.Fatal("validated reload status did not publish effective policy", published)
	}
	if _, clientSearchErr := client.Search(request); clientSearchErr == nil {
		t.Fatal("retired LDAP session survived policy publication")
	}
	reconnected, err := ldap.DialURL(fmt.Sprintf("ldap://127.0.0.1:%d", ports[2]))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := reconnected.Close(); closeErr != nil {
			t.Logf("close replacement LDAP connection: %v", closeErr)
		}
	}()
	reconnected.SetTimeout(5 * time.Second)
	if _, reconnectedSearchErr := reconnected.Search(request); reconnectedSearchErr != nil {
		t.Fatal("replacement LDAP generation did not serve traffic", reconnectedSearchErr)
	}
	waitStatus(2*time.Second, func(status windowsservice.Status) bool { return status.RetiredGenerations == 0 })
	started := time.Now()
	signalForegroundCtrlC(t, child.Process.Pid)
	select {
	case doneErr := <-done:
		finished = true
		if doneErr != nil {
			t.Fatal("normal foreground Ctrl+C failed", doneErr)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("normal foreground drain exceeded its 10s budget plus 2s allowance")
	}
	t.Logf("normal foreground native drain=%s", time.Since(started))
	owner, err := windowsplatform.OpenState(state)
	if err != nil {
		t.Fatal("normal foreground retained state ownership", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
}
