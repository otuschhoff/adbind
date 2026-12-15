package windowsinstall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/internal/winfixture"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/windowsjoin"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"github.com/otuschhoff/ldap/v3"
)

var (
	w20ServiceConsent = flag.String("w20-service-consent", "", "Manual isolated adbind-w20-t01 service qualification with retained dedicated credentials and read-only discovered DCs")
	w20ServiceBinary  = flag.String("w20-service-binary", "", "Absolute local path to the protected qualification adbind.exe build")
	w20ServiceControl = flag.String("w20-service-adctl", "", "Absolute local path to the protected qualification adctl.exe build")
)

func TestW20ManualDedicatedServiceIdentity(t *testing.T) {
	if *w20ServiceConsent == "" {
		t.Skip("requires separately authorized manually elevated isolated service qualification")
	}
	host, err := os.Hostname()
	if err != nil || !strings.EqualFold(host, "LABD1-NODE01") ||
		*w20ServiceConsent != "isolated-dedicated-service-read-only-dcs" ||
		!windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("exact host, elevation and isolated service consent required", err)
	}
	for _, path := range []string{*w20ServiceBinary, *w20ServiceControl} {
		if validatePathErr := winfixture.LocalPath(path); validatePathErr != nil {
			t.Fatal("explicit local qualification executables required", validatePathErr)
		}
	}
	const name = "adbind-w20-t01"
	const principal = "ADBW20T01$@EU.EXAMPLE.COM"
	const source = `C:\ProgramData\adbind-w20-4924-1791825932236428400\ADBW20T01\machine.keytab`
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	before, err := Inspect(ctx, nil, ManageOptions{Name: name, Timeout: 10 * time.Second})
	if err != nil || before.Installed || before.SCMState != "not-installed" {
		t.Fatal("isolated service and managed roots must be absent; refuse pre-existing instances", err)
	}
	body, err := netutil.ReadPrivateFile(filepath.Join(filepath.Dir(source), "ownership.json"), 16384)
	if err != nil {
		t.Fatal("exact protected ownership unavailable", err)
	}
	var owned windowsjoin.Record
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	err = decoder.Decode(&owned)
	if err == nil && decoder.Decode(new(json.RawMessage)) != io.EOF {
		err = errors.New("ownership requires exactly one JSON record")
	}
	clear(body)
	if err != nil || owned.Stage != windowsjoin.Published || owned.SchemaVersion != 1 ||
		owned.OperationID != "f013259cf1419ff02f4ba752bc4e042a" || owned.Plan.Keytab != source ||
		owned.Plan.Principal != principal || owned.Plan.Domain != "eu.example.com" ||
		owned.Object.GUID != "aaaaaaaa-0000-4000-8000-000000000002" ||
		owned.Object.SID != "S-1-5-21-647557796-3002075530-702996772-33603" || owned.Object.KVNO != 4 {
		t.Fatal("exact retained dedicated publication cannot be proven", err)
	}
	key, err := netutil.ReadPrivateFile(source, 65536)
	if err != nil {
		t.Fatal("protected dedicated keytab unavailable", err)
	}
	originalHash := sha256.Sum256(key)
	clear(key)
	if hex.EncodeToString(originalHash[:]) != owned.KeytabSHA256 {
		t.Fatal("retained keytab no longer matches the published ownership hash")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		view, inspectErr := Inspect(cleanup, nil, ManageOptions{Name: name, Timeout: 10 * time.Second})
		if inspectErr != nil {
			t.Error("cannot prove isolated installation ownership; preserve evidence rather than delete", inspectErr)
			return
		}
		if view.Installed {
			if !strings.EqualFold(view.Account, `NT SERVICE\`+name) ||
				view.Configuration == nil || view.Configuration.Kerberos == nil ||
				view.Configuration.Kerberos.Principal != principal {
				t.Error("isolated cleanup identity changed; no deletion permitted")
				return
			}
			if _, disableErr := Disable(cleanup, nil, ManageOptions{Name: name, Timeout: 30 * time.Second}); disableErr != nil {
				t.Error("isolated service cleanup stop/disable failed", disableErr)
				return
			}
			nativeCleanup(t, name)
		}
		key, readKeyErr := netutil.ReadPrivateFile(source, 65536)
		if readKeyErr != nil {
			t.Error("service qualification changed or removed the provisioning source", readKeyErr)
			return
		}
		hash := sha256.Sum256(key)
		clear(key)
		if hash != originalHash {
			t.Error("service qualification changed the provisioning source keytab")
		}
	})
	root := filepath.Join(t.TempDir(), "private")
	if prepareDirectoryErr := windowsplatform.PreparePrivateDirectory(root); prepareDirectoryErr != nil {
		t.Fatal(prepareDirectoryErr)
	}
	cfg := filepath.Join(root, "source.yaml")
	body = []byte("runtime: {profile: windows_proxy}\ndomain: {dns_domain: eu.example.com}\n" +
		"kerberos: {principal: '" + principal + "', kdc_override: labd1dc01.eu.example.com}\n" +
		"ldap: {use_tls: false, protection: gss_seal}\nlisteners:\n" +
		"  dns: {address: 127.0.0.1, port: 15453}\n" +
		"  kerberos: {address: 127.0.0.1, port: 15488}\n" +
		"  ldap: {address: 127.0.0.1, port: 15389}\n" +
		"ldap_proxy:\n  search_bases: ['CN=Computers,DC=eu,DC=example,DC=com']\n" +
		"  allowed_attributes: [objectGUID, objectSid, sAMAccountName, objectClass]\n" +
		"logging:\n  file: {enabled: true}\n")
	if writeConfigErr := os.WriteFile(cfg, body, 0o600); writeConfigErr != nil {
		t.Fatal(writeConfigErr)
	}
	fixture := serviceCommandFixture{
		control: *w20ServiceControl, name: name, config: cfg, binary: *w20ServiceBinary, keytab: source, principal: principal,
	}
	run := func(operation string, options ...string) []byte {
		t.Helper()
		step, stop := context.WithTimeout(ctx, 40*time.Second)
		defer stop()
		cmd := fixture.command(step, t, append([]string{operation, "--name", name}, options...))
		var output, diagnostics bytes.Buffer
		cmd.Stdout, cmd.Stderr = &output, &diagnostics
		if runCommandErr := cmd.Run(); runCommandErr != nil {
			t.Fatalf("isolated command %s failed: %v; diagnostics=%s", operation, runCommandErr, diagnostics.String())
		}
		return output.Bytes()
	}
	var installed Result
	if decodeInstalledErr := json.Unmarshal(run("enable", "--config", cfg,
		"--binary", fixture.binary, "--keytab", source, "--principal", principal,
		"--require-ready", "--json"), &installed); decodeInstalledErr != nil || installed.Status == nil ||
		installed.Status.Readiness != "ready" || !installed.Status.CredentialsVerified ||
		installed.Status.Policy == nil || installed.Status.Policy.Protection != "gss_seal" {
		t.Fatal("actual isolated service did not verify dedicated machine credentials", decodeInstalledErr)
	}
	var shown ServiceView
	if decodeShownErr := json.Unmarshal(run("show", "--json"), &shown); decodeShownErr != nil ||
		!strings.EqualFold(shown.Account, `NT SERVICE\`+name) || shown.Keytab == nil ||
		shown.Keytab.State != "valid-aes" || shown.Keytab.Identity.Principal != principal ||
		shown.Daemon == nil || !shown.Daemon.CredentialsVerified || shown.ServiceSID == "" ||
		shown.ServiceSID != shown.Daemon.ServiceSID {
		t.Fatal("actual service identity/status does not match the dedicated principal", decodeShownErr)
	}
	for _, listener := range shown.Daemon.Listeners {
		if !listener.Address.Addr().IsLoopback() || listener.State != "bound" {
			t.Fatal("isolated listener is not bound to loopback", listener)
		}
	}
	conn, err := ldap.DialURL("ldap://127.0.0.1:15389", ldap.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}))
	if err != nil {
		t.Fatal("local dedicated LDAP proxy connection failed", err)
	}
	conn.SetTimeout(10 * time.Second)
	response, searchErr := conn.Search(ldap.NewSearchRequest(
		"CN=ADBW20T01,CN=Computers,DC=eu,DC=example,DC=com", ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, 5, false, "(objectClass=computer)", []string{"objectGUID", "objectSid", "sAMAccountName"}, nil))
	if closeErr := conn.Close(); closeErr != nil {
		t.Error("close dedicated LDAP proxy connection", closeErr)
	}
	if searchErr != nil || response == nil || len(response.Entries) != 1 || len(response.Referrals) != 0 {
		t.Fatal("actual service protected directory proof failed", searchErr)
	}
	entry := response.Entries[0]
	guid := entry.GetEqualFoldRawAttributeValues("objectGUID")
	sid := entry.GetEqualFoldRawAttributeValues("objectSid")
	account := entry.GetEqualFoldAttributeValues("sAMAccountName")
	var decoded windows.GUID
	if len(guid) != 1 || len(guid[0]) != 16 || len(sid) != 1 || len(account) != 1 ||
		binary.Read(bytes.NewReader(guid[0]), binary.LittleEndian, &decoded) != nil ||
		!strings.EqualFold(decoded.String(), "{aaaaaaaa-0000-4000-8000-000000000002}") ||
		ldapattr.ExtractSID(string(sid[0])) != owned.Object.SID || !strings.EqualFold(account[0], "ADBW20T01$") {
		t.Fatal("actual-service directory identity did not match the owned disposable object")
	}
	run("restart", "--require-ready", "--json")
	run("log", "--source", "file", "--lines", "3", "--json")
	t.Logf("verified actual virtual service account=%s SID=%s dedicated principal=%s GUID=%s KVNO=%d protected LDAP=gss_seal; explicit isolated cleanup follows",
		shown.Account, shown.ServiceSID, principal, owned.Object.GUID, owned.Object.KVNO)
}
