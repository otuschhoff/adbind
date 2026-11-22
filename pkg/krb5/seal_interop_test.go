package krb5

import (
	"context"
	"errors"
	"net"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

func TestLiveADSealedReadOnly(t *testing.T) {
	domain := strings.ToLower(strings.TrimSpace(os.Getenv("ADBIND_LIVE_AD_DOMAIN")))
	path := os.Getenv("ADBIND_LIVE_KEYTAB")
	if domain == "" || path == "" {
		t.Skip("requires explicit consenting ADBIND_LIVE_AD_DOMAIN and ADBIND_LIVE_KEYTAB; bind/search/paging only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	kt, err := keytab.Load(path)
	if err != nil {
		t.Fatal("live keytab unavailable")
	}
	principal := ""
	for _, entry := range kt.Entries {
		if strings.EqualFold(entry.Principal.Realm, domain) && len(entry.Principal.Components) == 1 && strings.HasSuffix(entry.Principal.Components[0], "$") {
			principal = entry.Principal.Components[0] + "@" + strings.ToUpper(domain)
			break
		}
	}
	if principal == "" {
		t.Fatal("designated realm has no machine-account keytab principal")
	}
	_, records, err := net.DefaultResolver.LookupSRV(ctx, "kerberos", "tcp", domain)
	if err != nil || len(records) == 0 {
		t.Fatal("designated realm DC discovery failed", err)
	}
	sort.Slice(records, func(a, b int) bool { return records[a].Priority < records[b].Priority })
	host := strings.TrimSuffix(records[0].Target, ".")
	SetTopologyProvider(testTopologyProvider{servers: map[string][]string{domain: {host}}})
	t.Cleanup(func() { SetTopologyProvider(nil) })
	trust, err := ldaptransport.NewTrust(ldaptransport.Policy{CAFile: os.Getenv("ADBIND_LIVE_LDAP_CA_FILE")})
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := trust.TLSConfig(host)
	if err != nil {
		t.Fatal(err)
	}
	for _, useTLS := range []bool{false, true} {
		t.Run(map[bool]string{false: "gss_seal", true: "tls_gss_seal"}[useTLS], func(t *testing.T) {
			service := NewContextService(ctx, Config{Principal: principal, Keytab: path, DNSDomain: domain}, host)
			defer service.Close()
			spn := "ldap/" + host + "@" + strings.ToUpper(domain)
			adapter, err := service.GetGSSAPIClient(spn)
			if err != nil {
				t.Fatal("live service ticket unavailable", err)
			}
			if requireConfidentialityErr := adapter.RequireConfidentiality(); requireConfidentialityErr != nil {
				t.Fatal(requireConfidentialityErr)
			}
			conn, _, err := ldaptransport.DialSealed(ctx, "ldap://"+net.JoinHostPort(host, "389"), tlsConfig, nil, nil, ldaptransport.SealedBind{Client: adapter, SPN: spn, TLS: useTLS})
			if useTLS {
				if err == nil || !errors.Is(err, ldaptransport.ErrUnsupportedProtection) {
					t.Fatal("AD-incompatible TLS plus seal mode was not explicitly rejected", err)
				}
				return
			}
			if err != nil {
				t.Fatal("live confidentiality negotiation failed", err)
			}
			defer func() {
				if closeErr := conn.Close(); closeErr != nil {
					t.Errorf("close: %v", closeErr)
				}
			}()
			service.Close()
			root := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 2, false, "(objectClass=*)", []string{"defaultNamingContext"}, nil)
			found, err := conn.Search(root)
			if err != nil || len(found.Entries) != 1 {
				t.Fatal("sealed rootDSE after credential-service shutdown", err)
			}
			base := found.Entries[0].GetAttributeValue("defaultNamingContext")
			if base == "" {
				t.Fatal("live default naming context missing")
			}
			paging := ldap.NewControlPaging(1)
			request := ldap.NewSearchRequest(base, ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 0, 2, false, "(objectClass=container)", []string{"distinguishedName"}, []ldap.Control{paging})
			for page := 0; page < 2; page++ {
				reply, err := conn.Search(request)
				if err != nil || len(reply.Entries) != 1 {
					t.Fatal("bounded sealed page failed", page, err)
				}
				control, ok := ldap.FindControl(reply.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
				if !ok || len(control.Cookie) == 0 {
					t.Fatal("live fixture needs at least three top-level containers for two-page qualification")
				}
				paging.SetCookie(control.Cookie)
			}
			paging.PagingSize = 0
			if _, err := conn.Search(request); err != nil {
				t.Fatal("read-only paging cursor release failed", err)
			}
			if _, err := conn.Search(root); err != nil {
				t.Fatal("sealed connection reuse after paging failed", err)
			}
			t.Log("mutual confidentiality, rootDSE, two bounded pages, cursor release and connection reuse: PASS")
		})
	}
}
