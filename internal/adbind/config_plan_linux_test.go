//go:build linux

package adbind

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeLinuxPlan(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLinuxCommandChecksPolicyWithoutCredentialsOrRuntime(t *testing.T) {
	root := t.TempDir()
	key, logPath := filepath.Join(root, "missing.keytab"), filepath.Join(root, "logs", "events.jsonl")
	path := writeLinuxPlan(t, "domain: {dns_domain: example.test}\n"+
		"listeners: {ldap: {enabled: true, port: 1389}}\n"+
		"kerberos: {keytab: '"+key+"', principal: ALTERNATIVE$@EXAMPLE.TEST}\n"+
		"ldap_proxy: {auth: {mode: race, password_cache: {enabled: true}}}\n"+
		"logging: {file: {enabled: true, path: '"+logPath+"'}}\n")
	var output bytes.Buffer
	cmd := newLinuxCommand(nil, "dev")
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	cmd.SetArgs([]string{"--config", path, "--check-config"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var plan linuxProxyPlan
	if err := json.Unmarshal(output.Bytes(), &plan); err != nil {
		t.Fatal("check output is not exactly one JSON object", err, output.String())
	}
	if plan.SchemaVersion != 1 || plan.Status != "policy-validated" || !plan.RuntimeAvailable || plan.RuntimeGate != "" ||
		!plan.Settings.WinbindEnabled || !plan.Settings.Proxy.LDAP.Enabled || plan.Settings.Proxy.LDAP.Port != 1389 ||
		plan.Settings.Proxy.Identity.Principal != "ALTERNATIVE$@EXAMPLE.TEST" ||
		plan.Settings.Proxy.LDAPProxy.Auth.Mode != "race" || !plan.Settings.Proxy.LDAPProxy.Auth.PasswordCache.Enabled ||
		plan.ServiceLimits.ShutdownTimeout == 0 || plan.CacheLimits.LDAPMaxEntries != 10000 {
		t.Fatalf("incomplete policy plan: %+v", plan)
	}
	for _, file := range []string{key, filepath.Dir(logPath)} {
		if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("planning accessed or generated runtime input", file, err)
		}
	}
}

func TestLinuxCommandRefusesMissingRuntimeInputsBeforeSideEffects(t *testing.T) {
	root := t.TempDir()
	logPath, recordPath := filepath.Join(root, "logs", "events.jsonl"), filepath.Join(root, "record")
	path := writeLinuxPlan(t, "domain: {dns_domain: example.test}\nlisteners: {ldap: {enabled: true, port: 1389}}\n")
	cmd := newLinuxCommand(nil, "dev")
	cmd.SetArgs([]string{"--config", path, "--log-file", logPath, "--record-socket", recordPath, "--pprof", "--flush-cache"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("executable accepted unprovisioned runtime inputs")
	}
	for _, file := range []string{filepath.Dir(logPath), recordPath} {
		if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("runtime input validation ran after side effects", file, err)
		}
	}
}

func TestLinuxCommandPolicyCheckRejectsInvalidAndIgnoredInputs(t *testing.T) {
	for _, body := range []string{
		"runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\n",
		"runtime: {profile: linux_proxy}\ndomain: {dns_domain: example.test}\n",
		"listeners: {ldap: {enabled: true}}\n",
		"domain: {dns_domain: example.test}\nlisteners: {ldap: {enabled: true}}\nldap: {bind_password: never-print-this}\n",
	} {
		var output bytes.Buffer
		cmd := newLinuxCommand(nil, "dev")
		cmd.SetOut(&output)
		cmd.SetErr(&output)
		cmd.SetArgs([]string{"--config", writeLinuxPlan(t, body), "--check-config"})
		err := cmd.Execute()
		if err == nil || output.Len() != 0 || strings.Contains(err.Error(), "never-print-this") {
			t.Fatal("invalid plan succeeded or leaked input", err, output.String())
		}
	}
	for _, args := range [][]string{{"--flush-cache"}, {"--log-file", "/missing/events.jsonl"}, {"--gssapi-spn", "override"}, {"extra-argument"}} {
		cmd := newLinuxCommand(nil, "dev")
		path := writeLinuxPlan(t, "domain: {dns_domain: example.test}\n")
		cmd.SetArgs(append([]string{"--config", path, "--check-config"}, args...))
		if err := cmd.Execute(); err == nil {
			t.Fatal("planning silently ignored flags or positional arguments", args)
		}
	}
}

func TestLinuxCommandPolicyCheckPreservesDefaultWinbindAndOmitsSecrets(t *testing.T) {
	path := writeLinuxPlan(t, "domain: {dns_domain: example.test}\nldap: {bind_dn: fixture, bind_password: never-print-this}\n")
	var output bytes.Buffer
	cmd := newLinuxCommand(nil, "dev")
	cmd.SetOut(&output)
	cmd.SetArgs([]string{"--config", path, "--check-config"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var plan linuxProxyPlan
	if err := json.Unmarshal(output.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if !plan.RuntimeAvailable || plan.RuntimeGate != "" || !plan.Settings.WinbindEnabled ||
		plan.Settings.SocketPath != "/run/samba/winbindd/pipe" || plan.Settings.ProtocolVersion != 33 || plan.Settings.Proxy.LDAP.Enabled ||
		strings.Contains(output.String(), "never-print-this") || strings.Contains(output.String(), "bind_password") {
		t.Fatal("default Linux behavior or safe output changed", output.String())
	}
}

type failingPlanWriter struct{}

func (failingPlanWriter) Write([]byte) (int, error) { return 0, errors.New("plan output unavailable") }

func TestLinuxCommandPolicyCheckReportsOutputFailure(t *testing.T) {
	path := writeLinuxPlan(t, "domain: {dns_domain: example.test}\n")
	if err := checkLinuxProxyConfig(nil, path, failingPlanWriter{}); err == nil || !strings.Contains(err.Error(), "plan output unavailable") {
		t.Fatal("output failure hidden", err)
	}
}

func TestLinuxCommandPolicyCheckRejectsShortOutput(t *testing.T) {
	path := writeLinuxPlan(t, "domain: {dns_domain: example.test}\n")
	var valid bytes.Buffer
	if err := checkLinuxProxyConfig(nil, path, &valid); err != nil {
		t.Fatal(err)
	}
	for _, cause := range []error{nil, io.ErrClosedPipe} {
		for _, offset := range []int{0, 1, valid.Len() / 2, valid.Len() - 1} {
			writer := &previewOffsetWriter{remaining: offset, cause: cause}
			cmd := newLinuxCommand(nil, "dev")
			cmd.SetOut(writer)
			cmd.SetArgs([]string{"--config", path, "--check-config"})
			want := cause
			if want == nil {
				want = io.ErrShortWrite
			}
			if err := cmd.ExecuteContext(t.Context()); !errors.Is(err, want) {
				t.Fatalf("offset=%d cause=%v: output failure hidden: %v", offset, cause, err)
			}
			if writer.afterFailure != 0 || !bytes.Equal(writer.output.Bytes(), valid.Bytes()[:offset]) {
				t.Fatalf("offset=%d cause=%v: output was changed or retried", offset, cause)
			}
		}
	}
	writer := &previewOffsetWriter{remaining: valid.Len()}
	if err := checkLinuxProxyConfig(nil, path, writer); err != nil || !bytes.Equal(writer.output.Bytes(), valid.Bytes()) {
		t.Fatalf("complete output failed or changed: %v", err)
	}
}

func TestLinuxCommandRejectsCancelledPlanningBeforeInput(t *testing.T) {
	for _, flag := range []string{"--check-config", "--host-config-dry-run"} {
		t.Run(flag, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			cmd := newLinuxCommand(nil, "dev")
			var output bytes.Buffer
			cmd.SetOut(&output)
			cmd.SetArgs([]string{"--config", filepath.Join(t.TempDir(), "absent.yaml"), flag})
			err := cmd.ExecuteContext(ctx)
			if !errors.Is(err, context.Canceled) || output.Len() != 0 {
				t.Fatalf("cancelled planning accessed input, emitted output, or lost context: %v %q", err, output.String())
			}
		})
	}
}

const automountCommandPolicy = "automount_sync:\n  enabled: true\n  base_dn: OU=Linux,OU=Automount,DC=example,DC=test\n  allowed_mount_roots: [/home, /srv]\n  idle_timeout: 0\n"

func TestLinuxCommandChecksAutomountPolicyWithoutRuntimeInputs(t *testing.T) {
	dir := t.TempDir()
	keytab, identity, trust := filepath.Join(dir, "absent.keytab"), filepath.Join(dir, "absent.identity.json"), filepath.Join(dir, "absent-ca.pem")
	for _, winbind := range []bool{false, true} {
		t.Run(map[bool]string{false: "no-winbind", true: "winbind"}[winbind], func(t *testing.T) {
			body := "domain: {dns_domain: example.test}\n" + automountCommandPolicy +
				"winbind: {enabled: " + map[bool]string{false: "false", true: "true"}[winbind] + "}\n" +
				"listeners: {ldap: {enabled: false}, dns: {enabled: false}, kerberos: {enabled: false}}\n" +
				"kerberos: {keytab: '" + keytab + "', join_identity_file: '" + identity + "', principal: MACHINE$@EXAMPLE.TEST}\n" +
				"ldap: {server: 'ldaps://unreachable.example.test:1636', tls_ca_file: '" + trust + "'}\n"
			path := writeLinuxPlan(t, body)
			var output bytes.Buffer
			cmd := newLinuxCommand(nil, "dev")
			cmd.SetOut(&output)
			cmd.SetErr(&output)
			cmd.SetArgs([]string{"--config", path, "--check-config"})
			if err := cmd.Execute(); err != nil {
				t.Fatal("offline automount planning required credentials, directory, root or systemd", err)
			}
			var plan linuxProxyPlan
			if err := json.Unmarshal(output.Bytes(), &plan); err != nil {
				t.Fatal("plan is not a single JSON object", err, output.String())
			}
			policy := plan.Settings.AutomountSync
			if plan.Status != "policy-validated" || !plan.RuntimeAvailable || plan.RuntimeGate != "" ||
				plan.Settings.WinbindEnabled != winbind || plan.Settings.Proxy.LDAP.Enabled ||
				policy == nil || !policy.Enabled || policy.Schema != "rfc2307bis" || policy.MasterMap != "auto.master" ||
				policy.IdleTimeout != 0 || policy.RefreshInterval != 5*time.Minute || policy.MountTimeout != 90*time.Second ||
				!policy.Requirements.RootRequired || !policy.Requirements.SystemdRequired ||
				policy.Requirements.UnitDirectory != "/etc/systemd/system" || policy.Requirements.StateDirectory != "/var/lib/adbind/automount-sync" {
				t.Fatalf("incomplete or misleading AM00 plan: %+v, %+v", plan, policy)
			}
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(output.Bytes(), &raw); err != nil {
				t.Fatal(err)
			}
			var settings map[string]json.RawMessage
			if err := json.Unmarshal(raw["settings"], &settings); err != nil {
				t.Fatal(err)
			}
			var metadata map[string]json.RawMessage
			if err := json.Unmarshal(settings["automount_sync"], &metadata); err != nil {
				t.Fatal(err)
			}
			for _, field := range []string{
				"enabled", "base_dn", "schema", "master_map", "refresh_interval", "idle_timeout",
				"mount_timeout", "allowed_mount_roots", "allowed_fstypes", "requirements",
			} {
				if _, ok := metadata[field]; !ok {
					t.Fatal("required policy output field missing", field)
				}
			}
		})
	}
	for _, path := range []string{keytab, identity, trust} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("planning provisioned runtime inputs", path, err)
		}
	}
}

func TestLinuxCommandAutomountDisabledPlansAreByteIdentical(t *testing.T) {
	base := "domain: {dns_domain: example.test}\nldap: {bind_dn: fixture, bind_password: never-print-this}\n"
	var want string
	for _, block := range []string{"", "automount_sync: {}\n", "automount_sync: {enabled: false}\n"} {
		var output bytes.Buffer
		cmd := newLinuxCommand(nil, "dev")
		cmd.SetOut(&output)
		cmd.SetArgs([]string{"--config", writeLinuxPlan(t, base+block), "--check-config"})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if want == "" {
			want = output.String()
		}
		if output.String() != want || strings.Contains(output.String(), "automount_sync") || strings.Contains(output.String(), "never-print-this") {
			t.Fatal("disabled feature changed planning JSON or exposed credentials", output.String())
		}
	}
}

func TestLinuxCommandAutomountRuntimeFailsBeforeSideEffects(t *testing.T) {
	dir := t.TempDir()
	keytab, logPath, record, state := filepath.Join(dir, "missing.keytab"), filepath.Join(dir, "logs", "events.jsonl"),
		filepath.Join(dir, "record"), filepath.Join(dir, "state")
	body := "domain: {dns_domain: example.test}\nkerberos: {keytab: '" + keytab + "'}\n" + automountCommandPolicy
	cmd := newLinuxCommand(nil, "dev")
	cmd.SetArgs([]string{
		"--config", writeLinuxPlan(t, body), "--state-directory", state,
		"--log-file", logPath, "--record-socket", record, "--pprof", "--flush-cache",
	})
	if err := cmd.Execute(); err == nil {
		t.Fatal("runtime accepted missing protected inputs")
	}
	for _, path := range []string{keytab, filepath.Dir(logPath), record, state} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unimplemented runtime caused side effects", path, err)
		}
	}
}

func TestLinuxCommandAutomountInvalidPolicyProducesNoPlan(t *testing.T) {
	for _, block := range []string{
		"{enabled: true}", "{enabled: false, unknown: true}", "{idle_timeout: -1s}",
		"{base_dn: never-echo-this}", "{allowed_mount_roots: [/]}",
	} {
		var output bytes.Buffer
		cmd := newLinuxCommand(nil, "dev")
		cmd.SetOut(&output)
		cmd.SetErr(&output)
		cmd.SetArgs([]string{"--config", writeLinuxPlan(t, "domain: {dns_domain: example.test}\nautomount_sync: "+block+"\n"), "--check-config"})
		if err := cmd.Execute(); err == nil || strings.Contains(err.Error(), "never-echo-this") || output.Len() != 0 {
			t.Fatal("invalid policy emitted a success plan or raw value", err, output.String())
		}
	}
}
