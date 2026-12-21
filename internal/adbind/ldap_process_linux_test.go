//go:build linux

package adbind

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

func TestLinuxProtectedLDAPExecutable(t *testing.T) {
	t.Setenv("INVOCATION_ID", "synthetic-parent-systemd-service")
	t.Setenv("JOURNAL_STREAM", "synthetic-parent-journal")
	binary := buildLinuxDaemon(t)
	t.Run("certificate-cli", func(t *testing.T) {
		root := filepath.Dir(binary)
		cfg, configPath := runtimeFixtureIn(t, root, false, true)
		if err := os.Remove(cfg.Kerberos.Keytab); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		run := func(args ...string) ([]byte, string, error) {
			//nolint:gosec // G204: This runs the fixture-owned binary with fixed flags and fixture-owned paths, without a shell.
			cmd := exec.CommandContext(ctx, "./adbind", append([]string{"--config", configPath}, args...)...)
			cmd.Dir = root
			var stderr strings.Builder
			cmd.Stderr = &stderr
			stdout, err := cmd.Output()
			return stdout, stderr.String(), err
		}
		assertRejected := func(want string, args ...string) {
			t.Helper()
			stdout, stderr, err := run(args...)
			exit, ok := errors.AsType[*exec.ExitError](err)
			if !ok || exit.ExitCode() != 1 || len(stdout) != 0 || !strings.Contains(stderr, want) {
				t.Fatalf("want exit 1, empty stdout and %q; got err=%v, stdout bytes=%d, stderr=%q",
					want, err, len(stdout), stderr)
			}
		}
		state := filepath.Join(root, "state")
		assertRejected("instance directory must be a clean absolute path",
			"--state-directory", "state", "--renew-ldap-certificate")
		if _, statErr := os.Lstat(state); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("relative state path must not create instance state: %v", statErr)
		}
		assertRejected("--print-ldap-certificate cannot be combined with --check-config",
			"--check-config", "--print-ldap-certificate")

		public, stderr, err := run("--state-directory", state, "--renew-ldap-certificate")
		if err != nil {
			t.Fatalf("shipped offline certificate renewal: %v; stderr=%q", err, stderr)
		}
		block, rest := pem.Decode(public)
		if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 ||
			!strings.HasPrefix(string(public), "-----BEGIN CERTIFICATE-----\n") {
			t.Fatalf("renewal stdout must contain only one certificate PEM block (%d bytes)", len(public))
		}
		if _, parseErr := x509.ParseCertificate(block.Bytes); parseErr != nil {
			t.Fatalf("parse renewed public certificate: %v", parseErr)
		}
		fingerprint := fmt.Sprintf("SHA256=%x ", sha256.Sum256(block.Bytes))
		if !strings.Contains(stderr, fingerprint) {
			t.Fatalf("renewal stderr does not report the emitted certificate's fingerprint: %q", stderr)
		}
		exported, stderr, err := run("--state-directory", state, "--print-ldap-certificate")
		if err != nil || string(exported) != string(public) || !strings.Contains(stderr, fingerprint) {
			t.Fatalf("shipped public export must return the same certificate and a stderr fingerprint: %v; stderr=%q",
				err, stderr)
		}
		lock, err := lockLinuxInstance(state)
		if err != nil {
			t.Fatalf("certificate commands did not release instance ownership: %v", err)
		}
		closeLinuxFixture(t, lock)
	})
	for _, protection := range []string{"tls", "gss_seal"} {
		for _, winbind := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s-winbind-%t", protection, winbind), func(t *testing.T) {
				cfg, path := runtimeFixture(t, winbind, true)
				root := openLinuxFixtureRoot(t, filepath.Dir(path))
				configName := filepath.Base(path)
				ldapReservation, observeReservation, releaseReservations := reserveLinuxChildEndpoints(t)
				ldapAddress, ok := ldapReservation.Addr().(*net.TCPAddr)
				if !ok {
					t.Fatal("LDAP reservation has unexpected address type")
				}
				ldapPort := ldapAddress.Port
				ldapHost := ldapAddress.IP.String()
				cfg.Listeners.LDAP.Port = &ldapPort
				cfg.Listeners.LDAP.Address = ldapHost
				kt, err := keytab.Load(cfg.Kerberos.Keytab)
				if err != nil {
					t.Fatal(err)
				}
				upstream := ldaptest.StartMachine(nil, t, kt, protectedFixtureResponse)
				caPath := filepath.Join(filepath.Dir(path), "ca.pem")
				if writeFileErr := root.WriteFile("ca.pem", upstream.CAPEM, 0o600); writeFileErr != nil {
					t.Fatal(writeFileErr)
				}
				preflight, err := ldapclient.NewADClientContext(t.Context(), nil, ldapclient.Config{
					Server: upstream.URL, DNSDomain: "example.test", BaseDN: "dc=example,dc=test",
					TLSCAFile: caPath, Protection: protection, UseTLS: protection == "tls",
					KerberosKeytab: cfg.Kerberos.Keytab, KerberosPrincipal: cfg.Kerberos.Principal,
					KerberosKDCOverride: upstream.KDC, Isolated: true, ProxySearch: true,
				})
				if err != nil {
					t.Fatal("synthetic protected constructor", err)
				}
				preflight.Close()
				upstream.TLSMachines.Store(0)
				upstream.SealMachines.Store(0)
				upstream.SealedReads.Store(0)
				body, err := root.ReadFile(configName)
				if err != nil {
					t.Fatal(err)
				}
				// Replace the fixture's Kerberos stanza, not its private keytab.
				lines := strings.Split(string(body), "\n")
				for i, line := range lines {
					if strings.HasPrefix(line, "kerberos:") {
						lines[i] = fmt.Sprintf("kerberos: {keytab: '%s', principal: 'MACHINE$@EXAMPLE.TEST', kdc_override: '%s'}", cfg.Kerberos.Keytab, upstream.KDC)
					}
					if strings.HasPrefix(line, "  ldap:") {
						lines[i] = fmt.Sprintf("  ldap: {enabled: true, address: '%s', port: %d}", ldapHost, ldapPort)
					}
					if strings.HasPrefix(line, "service_limits:") {
						lines[i] = "service_limits: {shutdown_timeout: 5s, request_timeout: 100ms, io_timeout: 500ms}"
					}
				}
				lines = append(lines,
					fmt.Sprintf("ldap: {server: '%s', tls_ca_file: '%s'}", upstream.URL, caPath),
					fmt.Sprintf("ldap_proxy: {machine_protection: %s, auth: {caller_rate_per_second: 100, account_rate_per_second: 100}}", protection))
				if writeFileErr := root.WriteFile(configName, []byte(strings.Join(lines, "\n")), 0o600); writeFileErr != nil {
					t.Fatal(writeFileErr)
				}
				state := filepath.Join(filepath.Dir(path), "state")
				observe := observeReservation.Addr().String()
				releaseReservations()
				process := launchLinuxProcess(t, binary, []string{"--config", path, "--state-directory", state, "--observe-addr", observe}, nil, "")
				httpClient := &http.Client{Timeout: time.Second}
				snapshot := func() linuxRuntimeSnapshot {
					response, httpClientGetErr := httpClient.Get("http://" + observe + "/metrics")
					if httpClientGetErr != nil {
						return linuxRuntimeSnapshot{}
					}
					defer func() {
						if closeErr := response.Body.Close(); closeErr != nil {
							t.Error(closeErr)
						}
					}()
					var status struct {
						Runtime linuxRuntimeSnapshot `json:"runtime"`
					}
					if newDecoderDecodeErr := json.NewDecoder(response.Body).Decode(&status); newDecoderDecodeErr != nil {
						t.Fatal(newDecoderDecodeErr)
					}
					return status.Runtime
				}
				address := ldapReservation.Addr().String()
				var conn *ldap.Conn
				waitLinux(t, func() bool {
					if conn != nil {
						closeLinuxFixture(t, conn)
					}
					conn, err = ldap.DialURL("ldap://" + address)
					if err != nil {
						return false
					}
					conn.SetTimeout(time.Second)
					_, err = conn.Search(ldap.NewSearchRequest("dc=example,dc=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
						0, 1, false, "(objectClass=*)", []string{"cn"}, nil))
					return err == nil
				}, "shipped protected machine directory")
				closeLinuxFixture(t, conn)
				initialScans := 1
				if protection == "gss_seal" && winbind {
					initialScans = 2
				}
				waitLinux(t, func() bool {
					body, readFileErr := os.ReadFile(process.output)
					if readFileErr != nil {
						t.Fatal("read initial metadata scan progress", readFileErr)
					}
					for _, scan := range []string{"trust domain", "DC lookup", "domain info"} {
						if strings.Count(string(body), "[DOMAIN] Initial "+scan+" scan completed") < initialScans {
							return false
						}
					}
					return true
				}, "initial metadata scans before stable machine boundary")
				conn, err = ldap.DialURL("ldap://" + address)
				if err != nil {
					t.Fatal("connect after initial metadata scans", err)
				}
				conn.SetTimeout(time.Second)
				defer closeLinuxFixture(t, conn)
				if protection == "gss_seal" {
					if upstream.SealMachines.Load() == 0 || upstream.SealedReads.Load() == 0 {
						t.Fatal("machine Search was not encrypted with GSS")
					}
					if winbind && upstream.TLSMachines.Load() == 0 {
						t.Fatal("winbind lost its independent TLS machine channel")
					}
				} else if upstream.TLSMachines.Load() == 0 || upstream.SealMachines.Load() != 0 {
					t.Fatal("default machine channel was not TLS-only")
				}
				linuxExecutableMachineBoundary(t, conn)
				linuxExecutableAbandonAndUnbind(t, address)
				cert, err := root.ReadFile("state/ldap/ldap-server.pem")
				if err != nil {
					t.Fatal(err)
				}
				roots := x509.NewCertPool()
				if !roots.AppendCertsFromPEM(cert) {
					t.Fatal("generated proxy certificate unavailable")
				}
				if connStartTLSErr := conn.StartTLS(&tls.Config{RootCAs: roots, ServerName: ldapHost, MinVersion: tls.VersionTLS12}); connStartTLSErr != nil {
					t.Fatal("shipped StartTLS", connStartTLSErr)
				}
				if connBindErr := conn.Bind("alice@example.test", "fixture-valid"); connBindErr != nil {
					t.Fatal("verified-TLS user Bind", connBindErr)
				}
				result, err := conn.Search(ldap.NewSearchRequest("dc=example,dc=test", ldap.ScopeWholeSubtree,
					ldap.NeverDerefAliases, 0, 1, false, "(objectClass=*)", []string{"cn"}, nil))
				if err != nil || len(result.Entries) != 1 || result.Entries[0].GetAttributeValue("cn") != "user-only" {
					t.Fatal("user authority was replaced by machine authority", result, err)
				}
				time.Sleep(20 * time.Millisecond) // Refill the explicit 100/s account admission bucket.
				if err := conn.Bind("alice@example.test", "fixture-invalid"); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
					t.Fatal("failed rebind not rejected", err)
				}
				if _, err := conn.Search(ldap.NewSearchRequest("dc=example,dc=test", ldap.ScopeWholeSubtree,
					ldap.NeverDerefAliases, 0, 1, false, "(objectClass=*)", []string{"cn"}, nil)); !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
					t.Fatal("failed rebind restored machine authority", err)
				}
				if upstream.PlainOperations.Load() != 0 || upstream.UserBinds.Load() < 2 {
					t.Fatal("unprotected user channel or missing rebind", upstream.PlainOperations.Load(), upstream.UserBinds.Load())
				}
				previous := protection
				alternative := "gss_seal"
				if protection == "gss_seal" {
					alternative = "tls"
				}
				for _, next := range []string{alternative, protection} {
					generation := snapshot().Generation
					body, err := root.ReadFile(configName)
					if err != nil {
						t.Fatal(err)
					}
					body = []byte(strings.ReplaceAll(string(body), "machine_protection: "+previous, "machine_protection: "+next))
					if err := root.WriteFile(configName, body, 0o600); err != nil {
						t.Fatal(err)
					}
					if err := process.cmd.Process.Signal(syscall.SIGHUP); err != nil {
						t.Fatal(err)
					}
					waitLinux(t, func() bool {
						s := snapshot()
						return s.Generation > generation && s.DirectoryReady && s.Policy.Proxy.LDAPProxy.Protection == next
					}, "protected machine-policy replacement")
					previous = next
				}
				process.stop(t, syscall.SIGTERM)
				waitLinux(t, func() bool { return upstream.Active.Load() == 0 }, "all machine and user channels drained")
			})
		}
	}
}

func protectedFixtureResponse(request *ber.Packet, identity string) []byte {
	operation := request.Children[1].Tag
	if operation == ldap.ApplicationBindRequest {
		_, password, err := ldaptest.BindPassword(request)
		if err != nil || string(password) != "fixture-valid" {
			return ldaptest.Result(request, ldap.ApplicationBindResponse, ldap.LDAPResultInvalidCredentials)
		}
		return ldaptest.Result(request, ldap.ApplicationBindResponse, 0)
	}
	if operation != ldap.ApplicationSearchRequest {
		return nil
	}
	return protectedFixtureSearch(request, identity)
}

func protectedFixtureSearch(request *ber.Packet, identity string) []byte {
	base, ok := request.Children[1].Children[0].Value.(string)
	if !ok {
		return ldaptest.Result(request, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError)
	}
	filter, _ := ldap.DecompileFilter(request.Children[1].Children[6])
	if filter == "(cn=delayed)" {
		time.Sleep(200 * time.Millisecond)
	}
	if filter == "(cn=page-entry)" {
		return protectedFixturePage(request)
	}

	if filter == "(cn=range-entry)" || strings.EqualFold(base, "cn=Range,dc=example,dc=test") {
		attribute, values := "member;range=0-0", []string{"cn=One,dc=example,dc=test"}
		for _, field := range request.Children[1].Children[7].Children {
			if field.Value == "member;range=1-*" {
				attribute, values = "member;range=1-*", []string{"cn=Two,dc=example,dc=test"}
			}
		}
		return ldaptest.Search(request, ldap.NewEntry("cn=Range,dc=example,dc=test", map[string][]string{attribute: values}))
	}
	switch {
	case base == "":
		return ldaptest.Search(request, ldap.NewEntry("", map[string][]string{
			"highestCommittedUSN": {"1"}, "defaultNamingContext": {"dc=example,dc=test"},
			"configurationNamingContext": {"cn=Configuration,dc=example,dc=test"},
			"dsServiceName":              {"cn=NTDS Settings,cn=DC,cn=Configuration,dc=example,dc=test"},
		}))
	case strings.HasPrefix(strings.ToLower(base), "cn=ntds settings"):
		return ldaptest.Search(request, ldap.NewEntry(base, map[string][]string{
			"msDS-isRODC": {"FALSE"}, "objectGUID": {strings.Repeat("g", 16)},
		}))
	case strings.EqualFold(base, "cn=Alice,dc=example,dc=test") ||
		strings.Contains(string(request.Bytes()), "objectSid"):
		return ldaptest.Search(request, ldap.NewEntry("cn=Alice,dc=example,dc=test",
			map[string][]string{"objectSid": {string([]byte{1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0})}}))
	default:
		value := "machine-only"
		if identity != "machine" {
			value = "user-only"
		}
		return ldaptest.Search(request, ldap.NewEntry("cn=Alice,dc=example,dc=test", map[string][]string{"cn": {value}}))
	}
}

func protectedFixturePage(request *ber.Packet) []byte {
	entry := func(name string) *ldap.Entry {
		return ldap.NewEntry("cn="+name+",dc=example,dc=test", map[string][]string{"cn": {"page-entry"}})
	}
	if len(request.Children) != 3 {
		return ldaptest.Search(request, entry("One"), entry("Two"))
	}
	for _, packet := range request.Children[2].Children {
		control, err := ldap.DecodeControl(packet)
		page, ok := control.(*ldap.ControlPaging)
		if err != nil || !ok {
			continue
		}
		name, cookie := "One", []byte("fixture-page-two")
		if len(page.Cookie) > 0 {
			name, cookie = "Two", nil
		}
		response := ldap.NewControlPaging(1)
		response.SetCookie(cookie)
		return ldaptest.SearchWithControls(request, []ldap.Control{response}, entry(name))
	}
	return ldaptest.Search(request, entry("One"), entry("Two"))
}

func linuxExecutableMachineBoundary(t *testing.T, conn *ldap.Conn) {
	t.Helper()
	search := func(base, filter string, attributes []string, controls []ldap.Control) (*ldap.SearchResult, error) {
		return conn.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			0, 1, false, filter, attributes, controls))
	}
	result, err := conn.SearchWithPaging(ldap.NewSearchRequest("dc=example,dc=test", ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases, 0, 1, false, "(cn=page-entry)", []string{"cn"}, nil), 1)
	if err != nil || len(result.Entries) != 2 {
		t.Fatal("shipped paged search lost entries", result, err)
	}
	result, err = search("dc=example,dc=test", "(cn=range-entry)", []string{"member"}, nil)
	if err != nil || len(result.Entries) != 1 || len(result.Entries[0].GetAttributeValues("member")) != 2 {
		t.Fatal("shipped ranged membership was partial", result, err)
	}
	for _, query := range []struct {
		base, filter string
		attributes   []string
	}{
		{"dc=foreign,dc=test", "(objectClass=*)", []string{"cn"}},
		{"dc=example,dc=test", "(unicodePwd=*)", []string{"cn"}},
		{"dc=example,dc=test", "(objectClass=*)", []string{"unicodePwd"}},
	} {
		if _, err := search(query.base, query.filter, query.attributes, nil); !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
			t.Fatal("machine boundary allowed scope, filter or credential data", err)
		}
	}
	if _, err := search("dc=example,dc=test", "(objectClass=*)", []string{"cn"},
		[]ldap.Control{ldap.NewControlString("1.2.3.4", true, "")}); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailableCriticalExtension) {
		t.Fatal("critical unsupported control ignored", err)
	}
	modify := ldap.NewModifyRequest("cn=Alice,dc=example,dc=test", nil)
	modify.Replace("cn", []string{"forbidden"})
	if err := conn.Modify(modify); err == nil {
		t.Fatal("write accepted by read-only boundary")
	}
}
