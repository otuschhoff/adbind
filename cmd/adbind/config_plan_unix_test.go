//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
)

func writeLinuxPlan(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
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
	cmd := newLinuxCommand()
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
	if plan.SchemaVersion != 1 || plan.Status != "policy-validated" || plan.RuntimeAvailable || plan.RuntimeGate == "" ||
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

func TestLinuxCommandRefusesNewRuntimeBeforeSideEffects(t *testing.T) {
	root := t.TempDir()
	logPath, recordPath := filepath.Join(root, "logs", "events.jsonl"), filepath.Join(root, "record")
	path := writeLinuxPlan(t, "domain: {dns_domain: example.test}\nlisteners: {ldap: {enabled: true, port: 1389}}\n")
	cmd := newLinuxCommand()
	cmd.SetArgs([]string{"--config", path, "--log-file", logPath, "--record-socket", recordPath, "--pprof", "--flush-cache"})
	if err := cmd.Execute(); !errors.Is(err, config.ErrLinuxProxyRuntimeUnavailable) {
		t.Fatal("legacy executable accepted optional runtime policy", err)
	}
	for _, file := range []string{filepath.Dir(logPath), recordPath} {
		if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("runtime gate ran after side effects", file, err)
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
		cmd := newLinuxCommand()
		cmd.SetOut(&output)
		cmd.SetErr(&output)
		cmd.SetArgs([]string{"--config", writeLinuxPlan(t, body), "--check-config"})
		err := cmd.Execute()
		if err == nil || output.Len() != 0 || strings.Contains(err.Error(), "never-print-this") {
			t.Fatal("invalid plan succeeded or leaked input", err, output.String())
		}
	}
	for _, args := range [][]string{{"--flush-cache"}, {"--log-file", "/missing/events.jsonl"}, {"--gssapi-spn", "override"}, {"extra-argument"}} {
		cmd := newLinuxCommand()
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
	cmd := newLinuxCommand()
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
	if err := checkLinuxProxyConfig(path, failingPlanWriter{}); err == nil || !strings.Contains(err.Error(), "plan output unavailable") {
		t.Fatal("output failure hidden", err)
	}
}
