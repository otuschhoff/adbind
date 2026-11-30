package join

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/domain/discovery"
)

func TestLiveJoinedHostOwnershipReadOnly(t *testing.T) {
	domain := os.Getenv("ADBIND_LIVE_AD_DOMAIN")
	path := os.Getenv("ADBIND_LIVE_KEYTAB")
	if domain == "" || path == "" {
		t.Skip("requires explicit read-only AD domain/keytab authorization")
	}
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	name, err := HostComputerName(host)
	if err != nil {
		t.Fatal(err)
	}
	account := strings.ToUpper(name) + "$"
	opts := &resolvedOptions{
		Domain: domain, Realm: strings.ToUpper(domain), ComputerAccount: account,
		ComputerPrincipal: account + "@" + strings.ToUpper(domain), FQDN: computeFQDN(host, domain),
		TLSCAPath: os.Getenv("ADBIND_LIVE_LDAP_CA_FILE"),
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	opts.routing = dcrouter.NewOwner(nil)
	opts.resolver = newJoinResolver(nil, opts.routing, domain)
	if discoveryErr := discovery.EnsureDomainDiscovered(opts.routing, domain, opts.resolver); discoveryErr != nil {
		t.Fatal(discoveryErr)
	}
	url, ldapHost, err := chooseLDAPServer(opts.routing, domain, os.Getenv("ADBIND_LIVE_LDAP_SERVER"))
	if err != nil {
		t.Fatal(err)
	}
	baseDN := "DC=" + strings.ReplaceAll(domain, ".", ",DC=")
	entry, err := verifyProtectedComputerIdentity(ctx, nil, opts, url, ldapHost, path, baseDN)
	if err != nil {
		t.Fatal(err)
	}
	sid, guid, err := computerIdentityValues(entry)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("read-only host ownership: domain=%s principal=%s DC=%s DN=%s SID=%s GUID=%s FQDN=%s",
		domain, opts.ComputerPrincipal, ldapHost, entry.DN, sid, guid, opts.FQDN)
}
