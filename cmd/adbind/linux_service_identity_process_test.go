//go:build linux

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestNativeRootLinuxPrivateServiceIdentity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("dedicated native-root fixture drops daemon to UID/GID 65534; no account/service installation")
	}
	binary := os.Getenv("ADBIND_L11_TEST_DAEMON")
	if binary == "" {
		binary = buildLinuxDaemon(t)
	}
	f, identity := startNativeJoinedIdentityFixture(t, binary)
	f.process.stop(t, syscall.SIGTERM)
	root, err := os.MkdirTemp("/tmp", "adbind-l12-native-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"credentials", "state"} {
		path := filepath.Join(root, dir)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, 65534, 65534); err != nil {
			t.Fatal(err)
		}
	}
	keyPath := filepath.Join(root, "credentials", "machine.keytab")
	keys, err := os.ReadFile(filepath.Join(filepath.Dir(f.path), "machine.keytab"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keys)
	if err := os.WriteFile(keyPath, keys, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(keyPath, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	metadata := filepath.Join(root, "machine.identity.json")
	body, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metadata, body, 0o644); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(root, "adbind")
	image, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(executable, image, 0o755); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(root, "ca.pem")
	if err := os.WriteFile(ca, f.upstream.CAPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	body, err = os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err := yaml.Unmarshal(body, &settings); err != nil {
		t.Fatal(err)
	}
	settings["kerberos"] = map[string]any{"keytab": keyPath, "join_identity_file": metadata, "kdc_override": f.upstream.KDC}
	settings["ldap"] = map[string]any{"server": f.upstream.URL, "tls_ca_file": ca}
	body, err = yaml.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	f.path, f.state = filepath.Join(root, "config.yaml"), filepath.Join(root, "state")
	if err := os.WriteFile(f.path, body, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(f.path, 0, 65534); err != nil {
		t.Fatal(err)
	}
	args := []string{"--config", f.path, "--state-directory", f.state, "--observe-addr", f.observe, "--no-ldap-auto-refresh"}
	for restart := 0; restart < 2; restart++ {
		f.process = launchLinuxProcessAs(t, executable, args, nil, "", &syscall.Credential{Uid: 65534, Gid: 65534, NoSetGroups: false})
		waitLinux(t, func() bool { return f.snapshot(t).DirectoryReady }, "unprivileged private-keytab selected identity readiness")
		conn := f.dial(t)
		f.startTLS(t, conn)
		result := liveJoinedSearch(t, conn, cacheExecutableQuery(identity.ObjectDN, "(objectClass=computer)", "sAMAccountName"))
		if len(result.Entries) != 1 || result.Entries[0].GetEqualFoldAttributeValue("sAMAccountName") != "MACHINE$" {
			t.Fatal("service identity did not use the controlled external join binding")
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		if restart == 0 {
			generation := f.snapshot(t).Generation
			changed := identity
			changed.ObjectSID = "S-1-5-21-5-7-6-1001"
			changedBody, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(metadata, changedBody, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := f.process.cmd.Process.Signal(syscall.SIGHUP); err != nil {
				t.Fatal(err)
			}
			waitLinux(t, func() bool { return strings.Contains(f.snapshot(t).ReloadError, "restart required") }, "metadata-only ownership reload refusal")
			if f.snapshot(t).Generation != generation || !f.snapshot(t).DirectoryReady {
				t.Fatal("rejected ownership replacement changed the active generation")
			}
			original, err := json.Marshal(identity)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(metadata, original, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		f.process.stop(t, syscall.SIGTERM)
	}
	if err := os.Chown(metadata, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	f.process = launchLinuxProcessAs(t, executable, args, nil, "", &syscall.Credential{Uid: 65534, Gid: 65534})
	f.process.rejects(t, "owned by root")
	// An explicit anchor must never fall back to a keytab/hostname identity.
	if err := os.Remove(metadata); err != nil {
		t.Fatal(err)
	}
	f.process = launchLinuxProcessAs(t, executable, args, nil, "", &syscall.Credential{Uid: 65534, Gid: 65534})
	f.process.rejects(t, "identity file is missing")
	info, err := os.Stat(filepath.Dir(keyPath))
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatal("credential directory lost its private permissions", err)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatal("keytab lost its private permissions", err)
	}
	t.Log("native UID/GID 65534 high-port foreground, runtime-owned 0700/0600 credentials, root-controlled external metadata, protected readiness/read/two starts/missing-anchor refusal; synthetic AD, not systemd/reboot certification")
}
