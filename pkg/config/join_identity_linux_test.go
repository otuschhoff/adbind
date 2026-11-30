//go:build linux

package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/keytabutil"
)

func TestLinuxPendingJoinRefusesLegacyPrincipalFallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "machine.keytab")
	marker, err := json.Marshal(keytabutil.JoinPending{Version: 1, RecoveryDirectory: filepath.Join(dir, "private-recovery")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keytabutil.JoinPendingPath(path), marker, 0o600); err != nil {
		t.Fatal(err)
	}
	body := []byte(fmt.Sprintf("domain: {dns_domain: example.test}\nkerberos: {keytab: %q}\n", path))
	for _, parser := range []struct {
		name  string
		parse func([]byte) (*Config, error)
	}{
		{name: "plan", parse: func(data []byte) (*Config, error) { return ParseConfigPlan(nil, data) }},
		{name: "runtime", parse: func(data []byte) (*Config, error) { return ParseRuntimeConfigPlan(nil, data) }},
	} {
		t.Run(parser.name, func(t *testing.T) {
			cfg, parseErr := parser.parse(body)
			if cfg != nil || parseErr == nil {
				t.Fatalf("incomplete publication returned a configuration: cfg=%v error=%v", cfg, parseErr)
			}
			if !strings.Contains(parseErr.Error(), "pending join marker") &&
				!strings.Contains(parseErr.Error(), "incomplete join/SPN publication") {
				t.Fatalf("configuration failed for a reason other than pending ownership: %v", parseErr)
			}
		})
	}
	if cfg, parseErr := ParseOfflineConfigPlan(nil, body); parseErr != nil || cfg == nil {
		t.Fatal("credential-free planning unexpectedly read pending ownership", parseErr)
	}
}

func TestLinuxExplicitIdentityPathPlanAndReloadOwnership(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "keytab")
	if err := os.WriteFile(keyPath, []byte("offline ownership fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("domain: {dns_domain: example.test}\nwinbind: {enabled: false}\nkerberos: {keytab: %q, principal: 'ALT$@EXAMPLE.TEST', join_identity_file: '/etc/adbind/identity.json'}\n", keyPath)
	cfg, err := ParseOfflineConfigPlan(nil, []byte(body))
	if err != nil {
		t.Fatal("offline plan read nonexistent controlled identity", err)
	}
	if cfg == nil || cfg.Kerberos == nil {
		t.Fatal("offline plan lost the configuration or Kerberos policy")
	}
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil || settings.Proxy.JoinIdentityFile != "/etc/adbind/identity.json" {
		t.Fatal("explicit path did not map to effective plan", err)
	}
	for _, changed := range []string{
		strings.Replace(body, "/etc/adbind/identity.json", "relative.json", 1),
		"runtime: {profile: windows_proxy}\n" + body,
	} {
		if invalid, parseErr := ParseOfflineConfigPlan(nil, []byte(changed)); parseErr == nil || invalid != nil {
			t.Fatal("invalid/non-Linux identity path accepted", parseErr)
		}
	}
	if invalid, parseErr := ParseRuntimeConfigPlan(nil, []byte(body)); parseErr == nil || invalid != nil {
		t.Fatal("explicit missing anchor fell back to hostname/keytab", parseErr)
	}
	cfg.Kerberos.JoinIdentity = &keytabutil.JoinIdentity{
		Version: 1, Domain: "example.test", Principal: "ALT$@EXAMPLE.TEST",
		ObjectSID: "S-1-5-21-5-7-6-1000", ObjectGUID: "04030201-0605-0807-090a-0b0c0d0e0f10", KVNO: 1,
	}
	next := cfg.Snapshot()
	if next == nil || next.Kerberos == nil || next.Kerberos.JoinIdentity == nil {
		t.Fatal("snapshot lost the configuration or ownership metadata")
	}
	next.Kerberos.JoinIdentity.KVNO++
	if cfg.Kerberos.JoinIdentity.KVNO != 1 {
		t.Fatal("snapshot shared mutable ownership KVNO")
	}
	if err := cfg.ValidateReload(next); err != nil {
		t.Fatal("same-account metadata KVNO rotation was rejected", err)
	}
	next.Kerberos.JoinIdentity.ObjectSID = "S-1-5-21-5-7-6-1001"
	if err := cfg.ValidateReload(next); err == nil || !strings.Contains(err.Error(), "restart") {
		t.Fatal("same principal different AD ownership was hot-reloaded", err)
	}
}

func TestLinuxJoinMetadataRootHandoffAndExplicitConflict(t *testing.T) {
	dir := t.TempDir()
	keytabPath := filepath.Join(dir, "machine.keytab")
	identity := keytabutil.JoinIdentity{
		Version: 1, Domain: "example.test", Principal: "ALT$@EXAMPLE.TEST",
		ObjectDN: "CN=ALT,CN=Computers,DC=example,DC=test", ObjectSID: "S-1-5-21-5-7-6-1000",
		ObjectGUID: "04030201-0605-0807-090a-0b0c0d0e0f10", FQDN: "overlong-physical-host.example.test", KVNO: 263,
	}
	body, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(keytabutil.JoinIdentityPath(keytabPath), body, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	parse := func(principal string) (*Config, error) {
		return ParseConfigPlan(nil, []byte(fmt.Sprintf("runtime: {profile: linux_winbind}\ndomain: {dns_domain: example.test}\nkerberos: {keytab: %q, principal: %q}\n", keytabPath, principal)))
	}
	cfg, err := parse("")
	if os.Geteuid() != 0 {
		if cfg != nil || err == nil || !strings.Contains(err.Error(), "root") {
			t.Fatal("runtime-owned file overrode the machine identity", err)
		}
		return
	}
	if err != nil {
		t.Fatal("normal config bootstrap reverted to physical hostname", err)
	}
	if cfg == nil || cfg.Kerberos == nil || cfg.Kerberos.JoinIdentity == nil {
		t.Fatal("normal config bootstrap lost the configuration or ownership metadata")
	}
	if cfg.Kerberos.Principal != identity.Principal || cfg.principalSelection.Source != "join_metadata" {
		t.Fatal("normal config bootstrap reverted to physical hostname")
	}
	clone := cfg.Snapshot()
	if clone == nil || clone.Kerberos == nil || clone.Kerberos.JoinIdentity == nil {
		t.Fatal("snapshot lost the configuration or ownership metadata")
	}
	clone.Kerberos.JoinIdentity.Principal = "DIFFERENT$@EXAMPLE.TEST"
	if cfg.Kerberos.JoinIdentity.Principal != identity.Principal {
		t.Fatal("snapshot shared mutable ownership metadata")
	}
	if invalid, parseErr := parse("HOST$@EXAMPLE.TEST"); parseErr == nil || invalid != nil {
		t.Fatal("explicit principal conflict was ignored", parseErr)
	}
	if matching, parseErr := parse(identity.Principal); parseErr != nil || matching == nil {
		t.Fatal("matching explicit principal was refused", parseErr)
	}
}
