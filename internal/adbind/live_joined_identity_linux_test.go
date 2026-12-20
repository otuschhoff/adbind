//go:build linux

package adbind

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

func validateLiveJoinedHost(identity keytabutil.JoinIdentity, hostname, mode string) error {
	short := strings.Split(hostname, ".")[0]
	account, _, _ := strings.Cut(identity.Principal, "@")
	if short == "" || !strings.EqualFold(strings.Split(identity.FQDN, ".")[0], short) {
		return fmt.Errorf("join metadata must retain this physical host's DNS name")
	}
	switch mode {
	case "default":
		if len(short) > 15 || !strings.EqualFold(account, short+"$") {
			return fmt.Errorf("default qualification requires the actual hostname-derived account")
		}
	case "alternative":
		if len(short) <= 15 || len(account) < 2 || len(account) > 16 || strings.EqualFold(account, short+"$") {
			return fmt.Errorf("alternative qualification requires a real overlong physical hostname and valid selected account")
		}
	default:
		return fmt.Errorf("joined identity qualification must explicitly select default or alternative")
	}
	return nil
}

func TestLinuxLiveJoinedIdentityReadOnly(t *testing.T) {
	mode := os.Getenv("ADBIND_LIVE_JOINED_IDENTITY")
	if mode == "" {
		t.Skip("requires explicitly authorized actual default/overlong-host join artifacts and user/group read fixtures")
	}
	domain, keyPath := os.Getenv("ADBIND_LIVE_AD_DOMAIN"), os.Getenv("ADBIND_LIVE_KEYTAB")
	binary, controller := os.Getenv("ADBIND_LIVE_DAEMON"), os.Getenv("ADBIND_LIVE_ADCTL")
	userDN, groupDN := os.Getenv("ADBIND_LIVE_USER_DN"), os.Getenv("ADBIND_LIVE_GROUP_DN")
	for name, path := range map[string]string{"keytab": keyPath, "daemon": binary, "controller": controller} {
		if !filepath.IsAbs(path) {
			t.Fatalf("%s requires an absolute authorized path", name)
		}
	}
	for _, dn := range []string{userDN, groupDN} {
		parsed, err := ldap.ParseDN(dn)
		if err != nil || len(parsed.RDNs) == 0 {
			t.Fatal("qualification requires explicit valid authorized user/group DNs")
		}
	}
	identityFile := os.Getenv("ADBIND_LIVE_JOIN_IDENTITY_FILE")
	identity, err := keytabutil.ReadJoinIdentityFile(keyPath, identityFile)
	if err != nil || identity == nil {
		t.Fatal("actual successful join metadata required; legacy/constructed identity is not L11 evidence", err)
	}
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	if validateLiveJoinedHostErr := validateLiveJoinedHost(*identity, hostname, mode); validateLiveJoinedHostErr != nil {
		t.Fatal(validateLiveJoinedHostErr)
	}
	if domain == "" || !strings.EqualFold(identity.Domain, domain) {
		t.Fatal("explicit live domain differs from joined identity")
	}
	_, records, err := net.DefaultResolver.LookupSRV(t.Context(), "kerberos", "tcp", domain)
	if err != nil || len(records) == 0 {
		t.Fatal("live DC discovery", err)
	}
	dc := strings.TrimSuffix(records[0].Target, ".")
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			root := privateFixtureDirectory(t)
			port := availableLoopbackFixturePort(t)
			f := &linuxDirectoryFixture{
				path: filepath.Join(root, "config.yaml"), state: filepath.Join(root, "state"),
				url: fmt.Sprintf("ldap://127.0.0.1:%d", port), observe: fmt.Sprintf("127.0.0.1:%d", availableLoopbackFixturePort(t)),
			}
			f.http = newLinuxMetricsClient(t, f.observe, time.Second)
			// Deliberately omit principal: normal bootstrap must consume the join binding.
			settings := map[string]any{
				"domain": map[string]any{"dns_domain": domain}, "winbind": map[string]any{"enabled": false},
				"kerberos": map[string]any{"keytab": keyPath, "kdc_override": dc},
				"ldap":     liveJoinedLDAPSettings("ldap://"+dc+":389", os.Getenv("ADBIND_LIVE_LDAP_CA_FILE")),
				"listeners": map[string]any{
					"dns": map[string]any{"enabled": false}, "kerberos": map[string]any{"enabled": false},
					"ldap": map[string]any{"enabled": true, "port": port},
				},
				"ldap_proxy": map[string]any{
					"machine_protection": protection,
					"allowed_attributes": []string{"objectClass", "distinguishedName", "objectSid", "objectGUID", "sAMAccountName", "member", "memberOf"},
				},
				"service_limits": map[string]any{"shutdown_timeout": "2s", "request_timeout": "5s", "io_timeout": "5s"},
			}
			if identityFile != "" {
				settings["kerberos"] = map[string]any{"keytab": keyPath, "kdc_override": dc, "join_identity_file": identityFile}
			}
			body, err := yaml.Marshal(settings)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"--config", f.path, "--state-directory", f.state, "--observe-addr", f.observe, "--no-ldap-auto-refresh"}
			for restart := 0; restart < 2; restart++ {
				f.process = launchLinuxProcess(t, binary, args, nil, "")
				deadline := time.Now().Add(20 * time.Second)
				for !f.snapshot(t).DirectoryReady {
					if time.Now().After(deadline) {
						t.Fatal("joined directory did not become ready", f.snapshot(t).ReloadError)
					}
					time.Sleep(25 * time.Millisecond)
				}
				conn := f.dial(t)
				f.startTLS(t, conn)
				read := func(dn, class string) *ldap.Entry {
					t.Helper()
					query := cacheExecutableQuery(dn, "(objectClass="+class+")", "objectClass", "sAMAccountName", "objectSid", "objectGUID", "member", "memberOf")
					result := liveJoinedSearch(t, conn, query)
					if len(result.Entries) != 1 || len(result.Referrals) != 0 || result.Entries[0] == nil {
						t.Fatal("protected exact identity read failed")
					}
					deadline := time.Now().Add(8 * time.Second)
					for {
						before := f.snapshot(t).LDAP.Cache
						repeat := liveJoinedSearch(t, conn, query)
						after := f.snapshot(t).LDAP.Cache
						if reflect.DeepEqual(repeat, result) && after.Hits > before.Hits && after.Fills == before.Fills {
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("complete identical cached identity repeat required", before, after)
						}
						time.Sleep(25 * time.Millisecond)
					}
					return result.Entries[0]
				}
				machine := read(identity.ObjectDN, "computer")
				account, _, _ := strings.Cut(identity.Principal, "@")
				guids := machine.GetEqualFoldRawAttributeValues("objectGUID")
				if ldapattr.ExtractSID(machine.GetEqualFoldAttributeValue("objectSid")) != identity.ObjectSID ||
					len(guids) != 1 || !strings.EqualFold(ldapattr.FormatGUID(guids[0]), identity.ObjectGUID) ||
					!strings.EqualFold(machine.GetEqualFoldAttributeValue("sAMAccountName"), account) {
					t.Fatal("shipped machine reads differ from durable selected SID/GUID/principal")
				}
				user, group := read(userDN, "user"), read(groupDN, "group")
				member, membership := false, false
				for _, dn := range group.GetEqualFoldAttributeValues("member") {
					member = member || equalLiveDN(dn, userDN)
				}
				for _, dn := range user.GetEqualFoldAttributeValues("memberOf") {
					membership = membership || equalLiveDN(dn, groupDN)
				}
				if !member || !membership || user.GetEqualFoldAttributeValue("sAMAccountName") == "" || group.GetEqualFoldAttributeValue("sAMAccountName") == "" {
					t.Fatal("authorized fixtures must have actual direct member/memberOf links")
				}
				output, err := liveJoinedSPNList(t.Context(), controller, f.path)
				if err != nil {
					t.Fatalf("shipped SPN selected-account command failed: %v\n%s", err, output)
				}
				for _, host := range []string{strings.Split(identity.FQDN, ".")[0], identity.FQDN} {
					found := false
					for _, line := range strings.Split(string(output), "\n") {
						found = found || strings.EqualFold(line, "HOST/"+host+"@"+strings.ToUpper(domain))
					}
					if !found {
						t.Fatal("SPN command did not retain the physical host's selected-account keys")
					}
				}
				if err := conn.Close(); err != nil {
					t.Errorf("close connection: %v", err)
				}
				f.process.stop(t, syscall.SIGTERM)
				t.Logf("mode=%s restart=%d protection=%s DC=%s principal=%s SID=%s GUID=%s; protected direct user/group reads and cache repeats; no AD mutation",
					mode, restart, protection, dc, identity.Principal, identity.ObjectSID, identity.ObjectGUID)
			}
		})
	}
}

func liveJoinedSPNList(ctx context.Context, controller, configPath string) (_ []byte, err error) {
	if !filepath.IsAbs(controller) || !filepath.IsAbs(configPath) {
		return nil, errors.New("SPN list fixture requires absolute executable and configuration paths")
	}
	fd, err := unix.Open(controller, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("pin SPN list executable: %w", err)
	}
	executable := os.NewFile(uintptr(fd), controller)
	defer func() {
		if closeErr := executable.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close pinned SPN list executable: %w", closeErr))
		}
	}()
	// Execute the opened inode rather than resolving the operator-supplied path again.
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "spn", "list", "--config")
	cmd.ExtraFiles = []*os.File{executable}
	cmd.Args[0] = controller
	cmd.Args = append(cmd.Args, configPath)
	cmd.WaitDelay = time.Second
	output, err := cmd.CombinedOutput()
	if err != nil {
		return output, fmt.Errorf("run SPN list: %w", err)
	}
	return output, nil
}

func TestLiveJoinedSPNListPinnedArguments(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config with spaces.yaml")
	out, err := liveJoinedSPNList(t.Context(), "/bin/echo", path)
	if err != nil || string(out) != "spn list --config "+path+"\n" {
		t.Fatalf("pinned fixture returned %q, %v", out, err)
	}
	if _, err := liveJoinedSPNList(t.Context(), "/bin/echo", "relative.yaml"); err == nil {
		t.Fatal("accepted a relative config path")
	}
	if _, err := liveJoinedSPNList(t.Context(), "echo", path); err == nil {
		t.Fatal("accepted a PATH-resolved executable")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := liveJoinedSPNList(ctx, "/bin/echo", path); len(out) != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled SPN list returned %q, %v", out, err)
	}
}

func liveJoinedLDAPSettings(server, ca string) map[string]any {
	settings := map[string]any{"server": server}
	if ca != "" {
		settings["tls_ca_file"] = ca
	}
	return settings
}

func liveJoinedSearch(t *testing.T, conn *ldap.Conn, query *ldap.SearchRequest) *ldap.SearchResult {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for {
		result, err := conn.Search(query)
		if err == nil {
			return result
		}
		if !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) || time.Now().After(deadline) {
			t.Fatal("protected joined-identity search", err)
		}
		t.Log("explicit unavailable during topology reconciliation; bounded read-only retry")
		time.Sleep(100 * time.Millisecond)
	}
}

func equalLiveDN(left, right string) bool {
	l, lerr := ldap.ParseDN(left)
	r, rerr := ldap.ParseDN(right)
	return lerr == nil && rerr == nil && l.EqualFold(r)
}

func TestLiveJoinedFixtureOptionalTrustSettings(t *testing.T) {
	for _, ca := range []string{"", "/etc/ssl/certs/ca-certificates.crt"} {
		settings := map[string]any{
			"domain":    map[string]any{"dns_domain": "example.test"},
			"winbind":   map[string]any{"enabled": false},
			"kerberos":  map[string]any{"keytab": "/no-offline-credential-read/machine.keytab"},
			"ldap":      liveJoinedLDAPSettings("ldap://dc.example.test:389", ca),
			"listeners": map[string]any{"ldap": map[string]any{"enabled": true, "port": 1389}},
		}
		body, err := yaml.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := config.ParseOfflineConfigPlan(nil, body)
		if err != nil || cfg.LDAP.TLSCAFile != ca {
			t.Fatal("actual qualifier did not preserve optional verified system/custom trust", ca, err)
		}
	}
}

func TestLiveJoinedHostQualificationCannotSubstituteAnOverride(t *testing.T) {
	identity := keytabutil.JoinIdentity{Principal: "HOST1$@EXAMPLE.TEST", FQDN: "host1.example.test"}
	if err := validateLiveJoinedHost(identity, "host1", "default"); err != nil {
		t.Fatal(err)
	}
	identity.Principal = "ALT$@EXAMPLE.TEST"
	if validateLiveJoinedHost(identity, "host1", "alternative") == nil || validateLiveJoinedHost(identity, "host1", "default") == nil {
		t.Fatal("short-host override substituted for default/overlong qualification")
	}
	identity.FQDN = "abcdefghijklmnop.example.test"
	if err := validateLiveJoinedHost(identity, "abcdefghijklmnop", "alternative"); err != nil {
		t.Fatal(err)
	}
	identity.FQDN = "alt.example.test"
	if validateLiveJoinedHost(identity, "abcdefghijklmnop", "alternative") == nil {
		t.Fatal("invented account-based DNS identity accepted")
	}
}
