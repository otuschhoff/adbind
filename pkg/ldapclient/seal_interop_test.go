package ldapclient

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

func TestLiveADSealedClientReadOnly(t *testing.T) {
	config := liveADConfiguration(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, err := NewADClientContext(ctx, nil, config)
	if err != nil {
		t.Fatal("production sealed AD constructor", err)
	}
	defer client.Close()
	root := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 2, false, "(objectClass=*)", []string{"defaultNamingContext"}, nil)
	reply, err := client.WithContext(ctx).Search(root)
	if err != nil || len(reply.Entries) != 1 {
		t.Fatal("production sealed search", err)
	}
	base := reply.Entries[0].GetAttributeValue("defaultNamingContext")
	if base == "" {
		t.Fatal("default naming context missing")
	}
	query := ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 2, false, "(objectClass=domainDNS)", []string{"distinguishedName"}, nil)
	if entries, searchErr := client.WithContext(ctx).SearchWithPaging(query); searchErr != nil || len(entries) != 1 {
		t.Fatal("production sealed paging", searchErr)
	}
	auth, err := client.openAuthBindConnContext(ctx)
	if err != nil {
		t.Fatal("separate password transport must still verify TLS", err)
	}
	defer func() {
		if err := auth.Close(); err != nil {
			t.Errorf("close authenticated connection: %v", err)
		}
	}()
	if state, ok := auth.TLSConnectionState(); !ok || !state.HandshakeComplete || len(state.VerifiedChains) == 0 {
		t.Fatal("password transport inherited machine sealing instead of verified TLS")
	}
	if _, err := auth.Search(root); err != nil {
		t.Fatal("read-only password-channel rootDSE", err)
	}
	t.Log("production constructor, sealed search/paging and independent verified-TLS password channel: PASS; no password bind performed")
}

func liveADConfiguration(t *testing.T) Config {
	t.Helper()
	domain, path := strings.TrimSpace(os.Getenv("ADBIND_LIVE_AD_DOMAIN")), os.Getenv("ADBIND_LIVE_KEYTAB")
	if domain == "" || path == "" {
		t.Skip("requires explicit consenting AD domain/keytab; bind/search/paging only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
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
		t.Fatal("designated realm has no machine principal")
	}
	_, records, err := net.DefaultResolver.LookupSRV(ctx, "kerberos", "tcp", domain)
	if err != nil || len(records) == 0 {
		t.Fatal("live DC discovery failed", err)
	}
	host := strings.TrimSuffix(records[0].Target, ".")
	return Config{
		Server: "ldap://" + net.JoinHostPort(host, "389"), DNSDomain: domain,
		Protection: "gss_seal", TLSCAFile: os.Getenv("ADBIND_LIVE_LDAP_CA_FILE"),
		KerberosKeytab: path, KerberosPrincipal: principal, KerberosKDCOverride: host,
		Isolated: true, PageSize: 1,
	}
}

func TestLiveADProxyBoundedReadOnly(t *testing.T) {
	config := liveADConfiguration(t)
	config.ProxySearch = true
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			config := config
			config.Protection = protection
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			client, err := NewADClientContext(ctx, nil, config)
			if err != nil {
				t.Fatal("protected proxy constructor", err)
			}
			defer client.Close()
			if !client.ProxyReadReady() {
				t.Fatal("verified/authenticated bounded session not available")
			}
			root := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 2, false, "(objectClass=*)", []string{"defaultNamingContext"}, nil)
			result, err := client.ProxyReadContext(ctx, root)
			if err != nil || len(result.Entries) != 1 {
				t.Fatal("bounded rootDSE", err)
			}
			base := result.Entries[0].GetAttributeValue("defaultNamingContext")
			if base == "" {
				t.Fatal("bounded rootDSE lost its naming context")
			}
			query := ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 2, false, "(objectClass=domainDNS)", []string{"distinguishedName"}, []ldap.Control{ldap.NewControlPaging(1)})
			result, err = client.ProxyReadContext(ctx, query)
			if err != nil || len(result.Entries) != 1 || ldap.FindControl(result.Controls, ldap.ControlTypePaging) == nil {
				t.Fatal("bounded protected paging", err)
			}
			if len(result.Entries[0].Attributes) != 1 || !strings.EqualFold(result.Entries[0].Attributes[0].Name, "distinguishedName") {
				t.Fatal("proxy read expanded projection/cache attributes")
			}
			t.Log("bounded authenticated machine search/paging passed; no password bind or AD mutation")
		})
	}
}
