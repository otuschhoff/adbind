package windowsinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/otuschhoff/adbind/internal/winfixture"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

var (
	w15Binary  = flag.String("w15-binary", "", "Absolute local path to the approved W15 adbind.exe build")
	w15Control = flag.String("w15-adctl", "", "Absolute local path to the approved W15 adctl.exe build")
	w15Keytab  = flag.String("w15-keytab", "", "Protected task-owned temporary lab.keytab copy")
	w15Domain  = flag.String("w15-domain", "", "Approved read-only AD domain")
	w15Stage   = flag.String("w15-stage", "", "Task-owned temporary stage to secure before copying fixtures")
)

func TestW15PrepareStage(t *testing.T) {
	if *w15Stage == "" {
		t.Skip("explicit private staging path required")
	}
	if !strings.Contains(filepath.Base(*w15Stage), "adbind-w15-") {
		t.Fatal("stage must be a task-owned adbind-w15 directory")
	}
	if err := windowsplatform.PreparePrivateDirectory(*w15Stage); err != nil {
		t.Fatal(err)
	}
}

func TestW15NativeCommandSequence(t *testing.T) {
	if *w15Binary == "" || *w15Control == "" || *w15Keytab == "" || *w15Domain == "" {
		t.Skip("explicit isolated W15 qualification inputs required")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("isolated native qualification requires manual elevation")
	}
	if filepath.Base(*w15Keytab) != "lab.keytab" || !strings.Contains(filepath.Dir(*w15Keytab), "adbind-w15-") {
		t.Fatal("qualification requires a task-owned temporary lab.keytab copy")
	}
	if err := winfixture.LocalPath(*w15Keytab); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	ownerSID, _, err := descriptor.Owner()
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := descriptor.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if setSecurityErr := windows.SetNamedSecurityInfo(*w15Keytab, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		ownerSID, nil, acl, nil); setSecurityErr != nil {
		t.Fatal("secure temporary source", setSecurityErr)
	}
	source, err := netutil.ReadPrivateFile(*w15Keytab, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(source)
	name := strings.Replace(nativeName(t), "adbind-w14-", "adbind-w15-", 1)
	t.Cleanup(func() { nativeCleanup(t, name) })
	paths, err := instancePaths(name)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "private")
	if prepareDirectoryErr := windowsplatform.PreparePrivateDirectory(root); prepareDirectoryErr != nil {
		t.Fatal(prepareDirectoryErr)
	}
	cfg := filepath.Join(root, "source.yaml")
	body := "runtime: {profile: windows_proxy}\ndomain: {dns_domain: " + *w15Domain +
		"}\nldap: {use_tls: false, protection: gss_seal}\nlisteners:\n  dns: {port: 11553}\n  kerberos: {port: 11588}\n  ldap: {port: 11389}\nlogging:\n  file: {enabled: true}\n"
	if writeConfigErr := os.WriteFile(cfg, []byte(body), 0o600); writeConfigErr != nil {
		t.Fatal(writeConfigErr)
	}
	fixture := serviceCommandFixture{
		control: *w15Control, name: name, config: cfg, binary: *w15Binary, keytab: *w15Keytab,
	}
	run := func(wantExit int, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		cmd := fixture.command(ctx, t, args)
		var out, diagnostics bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &diagnostics
		runCommandErr := cmd.Run()
		exit := 0
		if runCommandErr != nil {
			var failure *exec.ExitError
			if !errors.As(runCommandErr, &failure) {
				t.Fatal("execute qualifier command", runCommandErr)
			}
			exit = failure.ExitCode()
		}
		if exit != wantExit {
			t.Fatalf("command %s exit=%d want=%d diagnostics=%s", args[0], exit, wantExit, diagnostics.String())
		}
		return out.Bytes()
	}
	decode := func(data []byte) ServiceView {
		t.Helper()
		var view ServiceView
		if decodeViewErr := json.Unmarshal(data, &view); decodeViewErr != nil || view.SchemaVersion != 1 || view.Name != name {
			t.Fatal("command did not output the expected schema", decodeViewErr)
		}
		return view
	}
	missing := decode(run(2, "status", "--name", name, "--json"))
	if missing.Installed || missing.SCMState != "not-installed" {
		t.Fatal("not-installed state", missing)
	}
	var enabled Result
	if decodeEnabledErr := json.Unmarshal(run(0, "enable", "--name", name, "--config", cfg, "--binary", fixture.binary,
		"--keytab", fixture.keytab, "--require-ready", "--json"), &enabled); decodeEnabledErr != nil ||
		enabled.Status == nil || enabled.Status.Readiness != "ready" {
		t.Fatal("initial enable", decodeEnabledErr)
	}
	initial := decode(run(0, "show", "--name", name, "--json"))
	if initial.Settings == nil || initial.Keytab == nil || initial.Keytab.State != "valid-aes" ||
		initial.Startup != "automatic" || !initial.DelayedStart || initial.Daemon == nil || initial.Daemon.LDAPMetrics == nil {
		t.Fatal("show omitted effective settings, identity, startup or metrics", initial)
	}
	decode(run(0, "status", "--name", name, "--json", "--require-ready"))
	for _, kind := range []string{"file", "eventlog", "auto"} {
		if len(run(0, "log", "--name", name, "--source", kind, "--component", "nonexistent.w15.fixture", "--json")) != 0 {
			t.Fatal("empty filtered history emitted output")
		}
		run(0, "log", "--name", name, "--source", kind, "--lines", "5", "--since", "1h ago", "--json")
	}
	restarted := decode(run(0, "restart", "--name", name, "--require-ready", "--json"))
	if restarted.Generation != initial.Generation || restarted.Daemon == nil ||
		restarted.Daemon.Instance == initial.Daemon.Instance || restarted.Readiness != "ready" {
		t.Fatal("restart did not replace the process while retaining installation generation", restarted)
	}
	sid, err := windowsplatform.ServiceSID(name)
	if err != nil {
		t.Fatal(err)
	}
	reader := nativeInstall{plan: &Plan{Paths: paths}, next: installation{SID: sid}}
	before := make(map[string]string)
	for _, path := range []string{
		paths.Config, paths.Keytab, filepath.Join(paths.DataDir, "installation.json"),
		filepath.Join(filepath.Dir(paths.Keytab), "ldap-server.crt"), filepath.Join(filepath.Dir(paths.Keytab), "ldap-server.key"),
	} {
		data, readManagedErr := reader.readManaged(path, false)
		if readManagedErr != nil {
			t.Fatal(readManagedErr)
		}
		before[path] = digest(data)
		clear(data)
	}
	manager, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer checkFixtureClose(t, "disconnect fixture SCM manager", manager.Disconnect)
	unrelatedName := strings.Replace(nativeName(t), "adbind-w14-", "adbind-w15-", 1)
	unrelated, err := manager.CreateService(unrelatedName, fixture.binary, mgr.Config{
		StartType: mgr.StartManual, Description: "W15 unrelated ownership fixture",
	})
	if err != nil {
		t.Fatal("create isolated unrelated ownership fixture", err)
	}
	t.Cleanup(func() {
		if deleteAndCloseErr := errors.Join(unrelated.Delete(), unrelated.Close()); deleteAndCloseErr != nil {
			t.Error("cleanup unrelated fixture", deleteAndCloseErr)
		}
	})
	beforeUnrelated, err := unrelated.Config()
	if err != nil {
		t.Fatal(err)
	}
	fixture.unrelated = unrelatedName
	for _, command := range []string{"show", "status", "disable", "restart"} {
		run(1, command, "--name", unrelatedName, "--json")
	}
	afterUnrelated, err := unrelated.Config()
	if err != nil || afterUnrelated.BinaryPathName != beforeUnrelated.BinaryPathName ||
		afterUnrelated.Description != beforeUnrelated.Description || afterUnrelated.StartType != beforeUnrelated.StartType {
		t.Fatal("service helpers modified an unrelated instance", err)
	}
	service, err := manager.OpenService(name)
	if err != nil {
		t.Fatal(err)
	}
	defer checkFixtureClose(t, "close fixture service handle", service.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	err = stopService(ctx, service)
	cancel()
	if err != nil {
		t.Fatal("prepare listener-conflict fixture", err)
	}
	held, err := net.Listen("tcp", "127.0.0.1:11389")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := held.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("close listener-conflict fixture: %v", closeErr)
		}
	})
	degraded := decode(run(0, "restart", "--name", name, "--json"))
	if degraded.Readiness == "ready" {
		t.Fatal("held listener became ready")
	}
	decode(run(2, "status", "--name", name, "--json", "--require-ready", "--timeout", "2s"))
	run(1, "restart", "--name", name, "--require-ready", "--timeout", "5s", "--json")
	if closeHeldErr := held.Close(); closeHeldErr != nil {
		t.Fatal(closeHeldErr)
	}
	decode(run(0, "restart", "--name", name, "--require-ready", "--json"))
	disabled := decode(run(0, "disable", "--name", name, "--json"))
	if disabled.Startup != "disabled" || disabled.SCMState != "stopped" || !disabled.Installed {
		t.Fatal("disable removed installation or retained startup", disabled)
	}
	for path, expected := range before {
		data, readManagedErr := reader.readManaged(path, false)
		if readManagedErr != nil {
			t.Fatal("disable removed a managed input", path, readManagedErr)
		}
		actual := digest(data)
		clear(data)
		if actual != expected {
			t.Fatal("disable altered managed input", path)
		}
	}
	decode(run(2, "status", "--name", name, "--json"))
	decode(run(0, "show", "--name", name, "--json"))
	decode(run(0, "disable", "--name", name, "--json"))
	run(1, "restart", "--name", name, "--json")
	run(0, "log", "--name", name, "--source", "file", "--lines", "3", "--json")
	currentSource, err := netutil.ReadPrivateFile(*w15Keytab, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(currentSource)
	if !bytes.Equal(source, currentSource) {
		t.Fatal("service commands changed the source keytab")
	}
	t.Logf("qualified isolated service %s; configuration/keytab/certificate/manifest preserved after disable", name)
}
