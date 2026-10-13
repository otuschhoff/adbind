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
	if err := os.WriteFile(keytabutil.JoinPendingPath(path), marker, 0644); err != nil {
		t.Fatal(err)
	}
	body := []byte(fmt.Sprintf("domain: {dns_domain: example.test}\nkerberos: {keytab: %q}\n", path))
	for _, parse := range []func([]byte) (*Config, error){ParseConfigPlan, ParseRuntimeConfigPlan} {
		if _, err := parse(body); err == nil {
			t.Fatal("incomplete publication reverted to a legacy hostname principal")
		}
	}
	if _, err := ParseOfflineConfigPlan(body); err != nil {
		t.Fatal("credential-free planning unexpectedly read pending ownership", err)
	}
}

func TestLinuxExplicitIdentityPathPlanAndReloadOwnership(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "keytab")
	if err := os.WriteFile(keyPath, []byte("offline ownership fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("domain: {dns_domain: example.test}\nwinbind: {enabled: false}\nkerberos: {keytab: %q, principal: 'ALT$@EXAMPLE.TEST', join_identity_file: '/etc/adbind/identity.json'}\n", keyPath)
	cfg, err := ParseOfflineConfigPlan([]byte(body))
	if err != nil {
		t.Fatal("offline plan read nonexistent controlled identity", err)
	}
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil || settings.Proxy.JoinIdentityFile != "/etc/adbind/identity.json" {
		t.Fatal("explicit path did not map to effective plan", err)
	}
	for _, changed := range []string{
		strings.Replace(body, "/etc/adbind/identity.json", "relative.json", 1),
		"runtime: {profile: windows_proxy}\n" + body,
	} {
		if _, err := ParseOfflineConfigPlan([]byte(changed)); err == nil {
			t.Fatal("invalid/non-Linux identity path accepted")
		}
	}
	if _, err := ParseRuntimeConfigPlan([]byte(body)); err == nil {
		t.Fatal("explicit missing anchor fell back to hostname/keytab")
	}
	cfg.Kerberos.JoinIdentity = &keytabutil.JoinIdentity{Version: 1, Domain: "example.test", Principal: "ALT$@EXAMPLE.TEST",
		ObjectSID: "S-1-5-21-5-7-6-1000", ObjectGUID: "04030201-0605-0807-090a-0b0c0d0e0f10", KVNO: 1}
	next := cfg.Snapshot()
	next.Kerberos.JoinIdentity.KVNO++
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
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}

	keytabPath := filepath.Join(dir, "machine.keytab")
	identity := keytabutil.JoinIdentity{Version: 1, Domain: "example.test", Principal: "ALT$@EXAMPLE.TEST",
		ObjectDN: "CN=ALT,CN=Computers,DC=example,DC=test", ObjectSID: "S-1-5-21-5-7-6-1000",
		ObjectGUID: "04030201-0605-0807-090a-0b0c0d0e0f10", FQDN: "overlong-physical-host.example.test", KVNO: 263}
	body, err := json.Marshal(identity)
	if err != nil || os.WriteFile(keytabutil.JoinIdentityPath(keytabPath), body, 0644) != nil {
		t.Fatal(err)
	}
	parse := func(principal string) (*Config, error) {
		return ParseConfigPlan([]byte(fmt.Sprintf("runtime: {profile: linux_winbind}\ndomain: {dns_domain: example.test}\nkerberos: {keytab: %q, principal: %q}\n", keytabPath, principal)))
	}
	cfg, err := parse("")
	if os.Geteuid() != 0 {
		if err == nil || !strings.Contains(err.Error(), "root") {
			t.Fatal("runtime-owned file overrode the machine identity", err)
		}
		return
	}
	if err != nil || cfg.Kerberos.Principal != identity.Principal || cfg.Kerberos.JoinIdentity == nil || cfg.principalSelection.Source != "join_metadata" {
		t.Fatal("normal config bootstrap reverted to physical hostname", err)
	}
	clone := cfg.Snapshot()
	clone.Kerberos.JoinIdentity.Principal = "DIFFERENT$@EXAMPLE.TEST"
	if cfg.Kerberos.JoinIdentity.Principal != identity.Principal {
		t.Fatal("snapshot shared mutable ownership metadata")
	}
	if _, err := parse("HOST$@EXAMPLE.TEST"); err == nil {
		t.Fatal("explicit principal conflict was ignored")
	}
	if _, err := parse(identity.Principal); err != nil {
		t.Fatal("matching explicit principal was refused", err)
	}
}
