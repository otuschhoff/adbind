//go:build linux

package adbind

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

func TestLinuxLiveDirectoryReadOnly(t *testing.T) {
	domain, keyPath, binary := os.Getenv("ADBIND_LIVE_AD_DOMAIN"), os.Getenv("ADBIND_LIVE_KEYTAB"), os.Getenv("ADBIND_LIVE_DAEMON")
	if domain == "" || keyPath == "" || binary == "" {
		t.Skip("requires explicitly authorized live domain/keytab and built daemon; read-only machine operations")
	}
	if !filepath.IsAbs(binary) || !filepath.IsAbs(keyPath) {
		t.Fatal("live daemon and keytab paths must be absolute")
	}
	kt, err := keytab.Load(keyPath)
	if err != nil {
		t.Fatal("authorized machine keytab unavailable")
	}
	principal, account := "", ""
	for _, entry := range kt.Entries {
		if strings.EqualFold(entry.Principal.Realm, domain) && len(entry.Principal.Components) == 1 && strings.HasSuffix(entry.Principal.Components[0], "$") {
			account = entry.Principal.Components[0]
			principal = account + "@" + strings.ToUpper(domain)
			break
		}
	}
	if principal == "" {
		t.Fatal("authorized realm has no machine principal")
	}
	_, records, err := net.DefaultResolver.LookupSRV(t.Context(), "kerberos", "tcp", domain)
	if err != nil || len(records) == 0 {
		t.Fatal("live DC discovery", err)
	}
	dc := strings.TrimSuffix(records[0].Target, ".")
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			root := privateFixtureDirectory(t)
			configRoot := openLinuxFixtureRoot(t, root)
			f := &linuxDirectoryFixture{
				path: filepath.Join(root, "config.yaml"), state: filepath.Join(root, "state"),
				url:     fmt.Sprintf("ldap://127.0.0.1:%d", availableLoopbackFixturePort(t)),
				observe: fmt.Sprintf("127.0.0.1:%d", availableLoopbackFixturePort(t)),
			}
			f.http = newLinuxMetricsClient(t, f.observe, time.Second)
			_, port, err := net.SplitHostPort(strings.TrimPrefix(f.url, "ldap://"))
			if err != nil {
				t.Fatal(err)
			}
			caOption := ""
			if ca := os.Getenv("ADBIND_LIVE_LDAP_CA_FILE"); ca != "" {
				caOption = fmt.Sprintf(", tls_ca_file: '%s'", ca)
			}
			body := fmt.Sprintf("domain: {dns_domain: '%s'}\nwinbind: {enabled: false}\n"+
				"kerberos: {keytab: '%s', principal: '%s', kdc_override: '%s'}\n"+
				"ldap: {server: 'ldap://%s:389'%s}\n"+
				"listeners:\n  dns: {enabled: false}\n  kerberos: {enabled: false}\n"+
				"  ldap: {enabled: true, port: %s}\n"+
				"ldap_proxy: {machine_protection: %s, allowed_attributes: [objectClass, distinguishedName, objectSid, objectGUID, sAMAccountName]}\n"+
				"service_limits: {shutdown_timeout: 2s, request_timeout: 5s, io_timeout: 5s}\n",
				domain, keyPath, principal, dc, dc, caOption, port, protection)
			if writeFileErr := configRoot.WriteFile("config.yaml", []byte(body), 0o600); writeFileErr != nil {
				t.Fatal(writeFileErr)
			}
			f.process = launchLinuxProcess(t, binary, []string{
				"--config", f.path, "--state-directory", f.state,
				"--observe-addr", f.observe, "--no-ldap-auto-refresh",
			}, nil, "")
			readyDeadline := time.Now().Add(20 * time.Second)
			for !f.snapshot(t).DirectoryReady {
				if time.Now().After(readyDeadline) {
					t.Fatal("live directory did not become ready", f.snapshot(t).ReloadError)
				}
				time.Sleep(25 * time.Millisecond)
			}
			conn := f.dial(t)
			f.startTLS(t, conn)
			rootQuery := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 2, false,
				"(objectClass=*)", []string{"supportedLDAPVersion"}, nil)
			reply, err := conn.Search(rootQuery)
			if err != nil || len(reply.Entries) != 1 {
				t.Fatal("live shipped rootDSE", err)
			}
			if reply.Entries[0].GetAttributeValue("supportedLDAPVersion") != "3" {
				t.Fatal("proxy did not advertise its supported LDAP version")
			}
			base := "DC=" + strings.Join(strings.Split(domain, "."), ",DC=")
			search := func(query *ldap.SearchRequest) *ldap.SearchResult {
				t.Helper()
				deadline := time.Now().Add(8 * time.Second)
				for {
					result, err := conn.Search(query)
					if err == nil {
						return result
					}
					if !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailable) || time.Now().After(deadline) {
						t.Fatal("live bounded machine search", err)
					}
					t.Log("explicit unavailable response during startup topology reconciliation; retrying read-only search")
					time.Sleep(100 * time.Millisecond)
				}
			}
			lookup := ldap.NewSearchRequest("CN=Computers,"+base, ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 2, 2, false,
				"(&(objectClass=computer)(sAMAccountName="+ldap.EscapeFilter(account)+"))",
				[]string{"distinguishedName", "objectSid", "objectGUID"}, nil)
			owner := search(lookup)
			if len(owner.Entries) != 1 || len(owner.Entries[0].GetRawAttributeValue("objectSid")) == 0 || len(owner.Entries[0].GetRawAttributeValue("objectGUID")) != 16 {
				t.Fatal("live selected machine SID/GUID ownership read was incomplete or ambiguous")
			}
			query := cacheExecutableQuery(owner.Entries[0].DN, "(objectClass=*)", "objectClass", "sAMAccountName", "objectSid", "objectGUID")
			cacheDeadline := time.Now().Add(8 * time.Second)
			for {
				search(query)
				before := f.snapshot(t).LDAP.Cache
				search(query)
				search(cacheExecutableQuery(owner.Entries[0].DN, "(objectClass=*)", "sAMAccountName"))
				after := f.snapshot(t).LDAP.Cache
				if after.Hits > before.Hits && after.ObjectHits > before.ObjectHits && after.Fills == before.Fills {
					break
				}
				if time.Now().After(cacheDeadline) {
					t.Fatal("live repeat did not prove exact/object cache hits", before, after)
				}
				t.Log("cache batch crossed startup pool reconciliation; requiring another complete exact/object hit batch")
				time.Sleep(100 * time.Millisecond)
			}
			f.process.stop(t, syscall.SIGTERM)
			t.Logf("PASS: shipped %s daemon, DC=%s, principal=%s, verified local StartTLS, machine SID/GUID read, exact/object cache hits and bounded SIGTERM; no password Bind or AD mutation", protection, dc, principal)
		})
	}
}
