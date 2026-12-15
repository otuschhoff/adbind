package domain

import (
	"context"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/ldap/v3"
)

func TestProtectedProxyWritableAndIdentityReads(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	dn := "CN=user,DC=testdomain,DC=local"
	sid := string([]byte{1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0})
	for _, rodc := range []string{"FALSE", "TRUE", ""} {
		t.Run(rodc, func(t *testing.T) {
			fixture := ldaptest.Start(nil, t, "dc.testdomain.local", func(packet *ber.Packet) []byte {
				if packet.Children[1].Tag == ldap.ApplicationBindRequest {
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
				}
				op := packet.Children[1]
				name, ok := op.Children[7].Children[0].Value.(string)
				if !ok {
					t.Error("identity search has a non-string attribute projection")
					return nil
				}
				switch name {
				case "objectSid":
					return ldaptest.Search(packet, ldap.NewEntry(dn, map[string][]string{"objectSid": {sid}}))
				case "dsServiceName":
					return ldaptest.Search(packet, ldap.NewEntry("", map[string][]string{
						"dsServiceName":              {"CN=NTDS Settings,CN=dc,CN=Configuration,DC=testdomain,DC=local"},
						"configurationNamingContext": {"CN=Configuration,DC=testdomain,DC=local"},
					}))
				case "msDS-isRODC":
					values := map[string][]string{}
					if rodc != "" {
						values["msDS-isRODC"] = []string{rodc}
					}
					values["objectGUID"] = []string{strings.Repeat("g", 16)}
					base, ok := op.Children[0].Value.(string)
					if !ok {
						t.Error("capability search has a non-string base DN")
						return nil
					}
					return ldaptest.Search(packet, ldap.NewEntry(base, values))
				}
				t.Error("unexpected identity/capability projection")
				return nil
			})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			trust, err := fixture.Trust.TLSConfig("dc.testdomain.local")
			if err != nil {
				t.Fatal(err)
			}
			conn, _, err := ldaptransport.DialProxy(ctx, fixture.URL, trust, fixture, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := conn.Close(); closeErr != nil {
					t.Errorf("close fixture proxy connection: %v", closeErr)
				}
			}()
			if bindErr := conn.Bind("CN=synthetic-machine", "fixture-only-machine"); bindErr != nil {
				t.Fatal(bindErr)
			}
			search := func(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
				return ldaputil.SearchBounded(ctx, conn, request, ldaptransport.ProxyFrameLimit)
			}
			if _, probeErr := probeProxyWritable(ctx, search); (probeErr == nil) != (rodc == "FALSE") {
				t.Fatal("unknown/RODC entered electorate", probeErr)
			}
			result, err := search(ctx, ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2, 2,
				false, "(objectClass=user)", []string{"objectSid"}, nil))
			if err != nil {
				t.Fatal(err)
			}
			identity, resolved, err := d.proxyBindIdentityResult(result)
			if err != nil || resolved != dn || !strings.Contains(identity, ":sid:") || fixture.PlainOperations.Load() != 0 {
				t.Fatal("protected identity resolution failed", identity, resolved, err)
			}
		})
	}
}

func TestProxyBindIdentityAndFrozenGenerationFailClosed(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	d.cfg.LDAPProxyReads = true
	for _, result := range []*ldap.SearchResult{
		{},
		{Entries: []*ldap.Entry{ldap.NewEntry("CN=user,DC=foreign,DC=test", map[string][]string{"objectSid": {"bad"}})}},
		{Entries: []*ldap.Entry{ldap.NewEntry("CN=user,DC=testdomain,DC=local", nil)}},
		{Entries: []*ldap.Entry{{}, {}}},
	} {
		if _, _, err := d.proxyBindIdentityResult(result); err == nil {
			t.Fatal("missing/foreign/ambiguous identity confirmed")
		}
	}
	client := &ldapclient.ADClient{}
	d.dcClients["dc.testdomain.local"] = client
	candidate := ProxyBindCandidate{
		Host: "dc.testdomain.local", domain: d,
		client: ldapClientCandidate{fqdn: "dc.testdomain.local", client: client},
	}
	d.ldapTopologyGeneration++
	if candidate.current() {
		t.Fatal("obsolete discovery generation stayed current")
	}
	if _, err := candidate.Bind(context.Background(), "identity", "CN=user", []byte("fixture")); !ldap.IsErrorWithCode(err, 52) {
		t.Fatal("obsolete candidate reached password transport", err)
	}
	if candidates, _, err := d.ProxyBindCandidates(context.Background(), 3); err != nil || len(candidates) != 0 {
		t.Fatal("unprotected/unlisted machine pool entered electorate", candidates, err)
	}
}

func TestProxyIdentityQueriesRejectForeignDomainAndEscapeFilters(t *testing.T) {
	for _, name := range []string{"user@foreign.test", "foreign.test\\user", "CN=user,DC=foreign,DC=test", "", " user", "user\x00name"} {
		if _, _, _, err := proxyIdentityQuery(name, "testdomain.local", "DC=testdomain,DC=local"); !ldap.IsErrorWithCode(err, 49) {
			t.Fatal("foreign/malformed identity accepted", name, err)
		}
	}
	for _, name := range []string{"user@testdomain.local", "TESTDOMAIN.LOCAL\\user", "user", "CN=user,DC=testdomain,DC=local", "user*)(cn*)"} {
		_, _, filter, err := proxyIdentityQuery(name, "testdomain.local", "DC=testdomain,DC=local")
		if err != nil {
			t.Fatal("valid bounded identity rejected", name, err)
		}
		if _, err := ldap.CompileFilter(filter); err != nil {
			t.Fatal("identity filter was not escaped", filter, err)
		}
	}
}
