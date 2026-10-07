package ldapclient

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

func TestLiveADSealedClientReadOnly(t *testing.T) {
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
	client, err := NewADClientContext(ctx, Config{
		Server: "ldap://" + net.JoinHostPort(host, "389"), DNSDomain: domain,
		Protection: "gss_seal", TLSCAFile: os.Getenv("ADBIND_LIVE_LDAP_CA_FILE"),
		KerberosKeytab: path, KerberosPrincipal: principal, KerberosKDCOverride: host,
		Isolated: true, PageSize: 1,
	})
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
	if entries, err := client.WithContext(ctx).SearchWithPaging(query); err != nil || len(entries) != 1 {
		t.Fatal("production sealed paging", err)
	}
	auth, err := client.openAuthBindConnContext(ctx)
	if err != nil {
		t.Fatal("separate password transport must still verify TLS", err)
	}
	defer auth.Close()
	if state, ok := auth.TLSConnectionState(); !ok || !state.HandshakeComplete || len(state.VerifiedChains) == 0 {
		t.Fatal("password transport inherited machine sealing instead of verified TLS")
	}
	if _, err := auth.Search(root); err != nil {
		t.Fatal("read-only password-channel rootDSE", err)
	}
	t.Log("production constructor, sealed search/paging and independent verified-TLS password channel: PASS; no password bind performed")
}
