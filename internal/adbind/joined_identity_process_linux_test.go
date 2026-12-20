//go:build linux

package adbind

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/ldap/v3"
)

func startNativeJoinedIdentityFixture(t *testing.T, binary string) (*linuxDirectoryFixture, keytabutil.JoinIdentity) {
	t.Helper()
	identity := keytabutil.JoinIdentity{
		Version: 1, Domain: "example.test", Principal: "MACHINE$@EXAMPLE.TEST",
		ObjectDN: "CN=MACHINE,CN=Computers,DC=example,DC=test", ObjectSID: "S-1-5-21-5-7-6-1000",
		ObjectGUID: "04030201-0605-0807-090a-0b0c0d0e0f10", FQDN: "physical-host.example.test", KVNO: 1,
	}
	values := map[string][]string{
		"objectClass": {"computer"}, "objectSid": {string([]byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 5, 0, 0, 0, 7, 0, 0, 0, 6, 0, 0, 0, 232, 3, 0, 0})},
		"objectGUID":     {string([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})},
		"sAMAccountName": {"MACHINE$"}, "dNSHostName": {identity.FQDN}, "msDS-KeyVersionNumber": {"1"},
	}
	f := startLinuxDirectoryFixture(t, binary,
		"{allowed_attributes: [objectClass, sAMAccountName, objectSid, objectGUID]}", "",
		func(packet *ber.Packet, authority string) []byte {
			if packet.Children[1].Tag != ldap.ApplicationSearchRequest {
				return protectedFixtureResponse(packet, authority)
			}
			fields := packet.Children[1].Children
			base, ok := fields[0].Value.(string)
			if !ok {
				return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError)
			}
			if base != "<GUID="+identity.ObjectGUID+">" && !strings.EqualFold(base, identity.ObjectDN) {
				return protectedFixtureResponse(packet, authority)
			}
			if authority != "machine" {
				t.Error("selected identity used non-machine authority")
			}
			selected := make(map[string][]string)
			for _, requested := range fields[7].Children {
				name, ok := requested.Value.(string)
				if !ok {
					return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError)
				}
				for attribute, value := range values {
					if strings.EqualFold(attribute, name) {
						selected[name] = value
					}
				}
			}
			return ldaptest.Search(packet, ldap.NewEntry(identity.ObjectDN, selected))
		})
	return f, identity
}

func TestNativeRootLinuxJoinedIdentityRestart(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-controlled joined identity requires dedicated native-root qualification")
	}
	binary := os.Getenv("ADBIND_L11_TEST_DAEMON")
	if binary == "" {
		binary = buildLinuxDaemon(t)
	} else if !filepath.IsAbs(binary) {
		t.Fatal("prebuilt native fixture daemon must have an absolute path")
	}
	f, identity := startNativeJoinedIdentityFixture(t, binary)
	f.process.stop(t, syscall.SIGTERM)
	encoded, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	root := openLinuxFixtureRoot(t, filepath.Dir(f.path))
	if writeFileErr := root.WriteFile(keytabutil.JoinIdentityPath("machine.keytab"), encoded, 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	name := filepath.Base(f.path)
	body, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	body = []byte(strings.Replace(string(body), ", principal: 'MACHINE$@EXAMPLE.TEST'", "", 1))
	if writeFileErr := root.WriteFile(name, body, 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	args := []string{"--config", f.path, "--state-directory", f.state, "--observe-addr", f.observe, "--no-ldap-auto-refresh"}
	for restart := 0; restart < 2; restart++ {
		f.process = launchLinuxProcess(t, binary, args, nil, "")
		waitLinux(t, func() bool { return f.snapshot(t).DirectoryReady }, "selected joined account readiness after restart")
		conn := f.dial(t)
		f.startTLS(t, conn)
		query := cacheExecutableQuery(identity.ObjectDN, "(objectClass=computer)", "sAMAccountName", "objectSid", "objectGUID")
		entry := liveJoinedSearch(t, conn, query)
		if len(entry.Entries) != 1 || entry.Entries[0].GetEqualFoldAttributeValue("sAMAccountName") != "MACHINE$" {
			t.Fatal("normal daemon omitted-principal handoff changed the selected account")
		}
		before := f.snapshot(t).LDAP.Cache
		liveJoinedSearch(t, conn, query)
		after := f.snapshot(t).LDAP.Cache
		if after.Hits <= before.Hits || after.Fills != before.Fills {
			t.Fatal("selected joined-account repeat did not hit", before, after)
		}
		if connCloseErr := conn.Close(); connCloseErr != nil {
			t.Fatal(connCloseErr)
		}
		f.process.stop(t, syscall.SIGTERM)
	}
	marker, err := json.Marshal(keytabutil.JoinPending{Version: 1, RecoveryDirectory: filepath.Join(filepath.Dir(f.path), "private-recovery")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keytabutil.JoinPendingPath(filepath.Join(filepath.Dir(f.path), "machine.keytab")), marker, 0o600); err != nil {
		t.Fatal(err)
	}
	f.process = launchLinuxProcess(t, binary, args, nil, "")
	f.process.rejects(t, "recovery_required")
	t.Log("actual daemon root-controlled selected metadata, protected identity/cache across two restarts, and pending-state refusal; synthetic AD/KDC, not live join qualification")
}
