//go:build linux

package adbind

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/pkg/keytabutil"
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
		if removeAllErr := os.RemoveAll(root); removeAllErr != nil {
			t.Error(removeAllErr)
		}
	})
	fixtureRoot := openLinuxFixtureRoot(t, root)
	if chmodErr := fixtureRoot.Chmod(".", 0o700); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	for _, dir := range []string{"credentials", "state"} {
		if mkdirErr := fixtureRoot.Mkdir(dir, 0o700); mkdirErr != nil {
			t.Fatal(mkdirErr)
		}
		if chownErr := fixtureRoot.Chown(dir, 65534, 65534); chownErr != nil {
			t.Fatal(chownErr)
		}
	}
	keyPath := filepath.Join(root, "credentials", "machine.keytab")
	joinedRoot := openLinuxFixtureRoot(t, filepath.Dir(f.path))
	keys, err := joinedRoot.ReadFile("machine.keytab")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keys)
	if writeFileErr := fixtureRoot.WriteFile("credentials/machine.keytab", keys, 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	if chownErr := fixtureRoot.Chown("credentials/machine.keytab", 65534, 65534); chownErr != nil {
		t.Fatal(chownErr)
	}
	metadata := filepath.Join(root, "machine.identity.json")
	body, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	if writeFileErr := fixtureRoot.WriteFile("machine.identity.json", body, 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	executable := filepath.Join(root, "adbind")
	buildRoot := openLinuxFixtureRoot(t, filepath.Dir(binary))
	image, err := buildRoot.ReadFile(filepath.Base(binary))
	if err != nil {
		t.Fatal(err)
	}
	if writeFileErr := fixtureRoot.WriteFile("adbind", image, 0o700); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	ca := filepath.Join(root, "ca.pem")
	if writeFileErr := fixtureRoot.WriteFile("ca.pem", f.upstream.CAPEM, 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	body, err = joinedRoot.ReadFile(filepath.Base(f.path))
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if yamlUnmarshalErr := yaml.Unmarshal(body, &settings); yamlUnmarshalErr != nil {
		t.Fatal(yamlUnmarshalErr)
	}
	if settings == nil {
		t.Fatal("service identity fixture configuration must be a YAML mapping")
	}
	settings["kerberos"] = map[string]any{"keytab": keyPath, "join_identity_file": metadata, "kdc_override": f.upstream.KDC}
	settings["ldap"] = map[string]any{"server": f.upstream.URL, "tls_ca_file": ca}
	body, err = yaml.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	f.path, f.state = filepath.Join(root, "config.yaml"), filepath.Join(root, "state")
	if writeFileErr := fixtureRoot.WriteFile("config.yaml", body, 0o640); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	if chownErr := fixtureRoot.Chown("config.yaml", 0, 65534); chownErr != nil {
		t.Fatal(chownErr)
	}
	args := []string{"--config", f.path, "--state-directory", f.state, "--observe-addr", f.observe, "--no-ldap-auto-refresh"}
	for restart := range 2 {
		f.process = launchLinuxProcessAs(t, executable, args, nil, "", &syscall.Credential{Uid: 65534, Gid: 65534, NoSetGroups: false})
		waitLinux(t, func() bool { return f.snapshot(t).DirectoryReady }, "unprivileged private-keytab selected identity readiness")
		conn := f.dial(t)
		f.startTLS(t, conn)
		result := liveJoinedSearch(t, conn, cacheExecutableQuery(identity.ObjectDN, "(objectClass=computer)", "sAMAccountName"))
		if len(result.Entries) != 1 || result.Entries[0].GetEqualFoldAttributeValue("sAMAccountName") != "MACHINE$" {
			t.Fatal("service identity did not use the controlled external join binding")
		}
		if connCloseErr := conn.Close(); connCloseErr != nil {
			t.Fatal(connCloseErr)
		}
		if restart == 0 {
			f.checkMetadataReloadRefusal(t, identity, metadata)
		}
		f.process.stop(t, syscall.SIGTERM)
	}
	if chownErr := os.Chown(metadata, 65534, 65534); chownErr != nil {
		t.Fatal(chownErr)
	}
	f.process = launchLinuxProcessAs(t, executable, args, nil, "", &syscall.Credential{Uid: 65534, Gid: 65534})
	f.process.rejects(t, "owned by root")
	// An explicit anchor must never fall back to a keytab/hostname identity.
	if removeErr := os.Remove(metadata); removeErr != nil {
		t.Fatal(removeErr)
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

func (f *linuxDirectoryFixture) checkMetadataReloadRefusal(
	t *testing.T, identity keytabutil.JoinIdentity, metadata string,
) {
	t.Helper()
	root := openLinuxFixtureRoot(t, filepath.Dir(metadata))
	name := filepath.Base(metadata)
	generation := f.snapshot(t).Generation
	changed := identity
	changed.ObjectSID = "S-1-5-21-5-7-6-1001"
	changedBody, marshalErr := json.Marshal(changed)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	if writeFileErr := root.WriteFile(name, changedBody, 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	if processSignalErr := f.process.cmd.Process.Signal(syscall.SIGHUP); processSignalErr != nil {
		t.Fatal(processSignalErr)
	}
	waitLinux(t, func() bool {
		return strings.Contains(f.snapshot(t).ReloadError, "restart required")
	}, "metadata-only ownership reload refusal")
	if f.snapshot(t).Generation != generation || !f.snapshot(t).DirectoryReady {
		t.Fatal("rejected ownership replacement changed the active generation")
	}
	original, marshalErr := json.Marshal(identity)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	if writeFileErr := root.WriteFile(name, original, 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
}
