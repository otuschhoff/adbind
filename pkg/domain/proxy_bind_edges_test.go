package domain

import (
	"context"
	"strings"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func TestProxyUserIdentityConfirmationRejectsReassignedDNAndMalformedSID(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	dn := "CN=user,DC=testdomain,DC=local"
	sid := string([]byte{1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0})
	entry := ldap.NewEntry(dn, map[string][]string{"OBJECTSID": {sid}})
	identity, _, err := d.proxyBindIdentityResult(&ldap.SearchResult{Entries: []*ldap.Entry{entry}})
	if err != nil {
		t.Fatal("attribute case changed identity", err)
	}
	for _, test := range []struct {
		name   string
		result *ldap.SearchResult
		ok     bool
	}{
		{"same", &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, true},
		{"renamed", &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=other,DC=testdomain,DC=local", map[string][]string{"objectSid": {sid}})}}, false},
		{"reassigned", &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(dn, map[string][]string{"objectSid": {strings.Repeat("x", 12)}})}}, false},
		{"duplicate", &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(dn, map[string][]string{"objectSid": {sid, sid}})}}, false},
		{"missing", &ldap.SearchResult{}, false},
		{"nil", nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := d.confirmProxyUserIdentity(context.Background(), func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
				return test.result, nil
			}, identity, dn)
			if (err == nil) != test.ok {
				t.Fatal("unconfirmed Bind identity accepted", err)
			}
		})
	}
}

func TestWritableDCRequiresUniqueGuidAndExplicitFalseCapability(t *testing.T) {
	for _, test := range []struct {
		guid []string
		flag []string
		ok   bool
	}{
		{[]string{strings.Repeat("g", 16)}, []string{"FALSE"}, true},
		{nil, []string{"FALSE"}, false},
		{[]string{"short"}, []string{"FALSE"}, false},
		{[]string{strings.Repeat("g", 16)}, nil, false},
		{[]string{strings.Repeat("g", 16)}, []string{"FALSE", "TRUE"}, false},
	} {
		calls := 0
		id, err := probeProxyWritable(context.Background(), func(_ context.Context, q *ldap.SearchRequest) (*ldap.SearchResult, error) {
			calls++
			if q.BaseDN == "" {
				return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{
					"DSSERVICENAME":              {"CN=NTDS Settings,CN=dc,CN=Configuration,DC=testdomain,DC=local"},
					"CONFIGURATIONNAMINGCONTEXT": {"CN=Configuration,DC=testdomain,DC=local"},
				})}}, nil
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(q.BaseDN, map[string][]string{
				"MSDS-ISRODC": test.flag, "OBJECTGUID": test.guid,
			})}}, nil
		})
		if (err == nil) != test.ok || calls != 2 || test.ok && id == "" {
			t.Fatal("writability or server identity was inferred", id, err, calls)
		}
	}
}

func TestProxyIdentityControlCharsAndNilGuards(t *testing.T) {
	for _, bad := range []string{
		"alice\nbob",
		"alice\rbob",
		"alice\x1bbob",
		`testdomain.local\alice\extra`,
		"alice@bad@testdomain.local",
	} {
		if _, _, _, err := proxyIdentityQuery(bad, "testdomain.local", "DC=testdomain,DC=local"); err == nil {
			t.Fatalf("proxyIdentityQuery(%q) unexpectedly succeeded", bad)
		}
	}
	if _, _, filter, err := proxyIdentityQuery(`testdomain.local\alice`, "testdomain.local", "DC=testdomain,DC=local"); err != nil || !strings.Contains(filter, "sAMAccountName=alice") {
		t.Fatalf("domain\\user query = (%q, %v)", filter, err)
	}
	if _, _, filter, err := proxyIdentityQuery("alice@testdomain.local", "testdomain.local", "DC=testdomain,DC=local"); err != nil || !strings.Contains(filter, "userPrincipalName=alice@testdomain.local") {
		t.Fatalf("UPN query = (%q, %v)", filter, err)
	}

	var nilCtx context.Context
	var nilDomain *Domain
	if nilDomain.ProxyReadCacheGeneration() != "" {
		t.Fatal("nil Domain.ProxyReadCacheGeneration should return empty string")
	}
	if _, _, err := nilDomain.ResolveProxyBindIdentity(t.Context(), "alice"); err == nil {
		t.Fatal("expected error from nil Domain.ResolveProxyBindIdentity")
	}
	if _, _, err := nilDomain.ResolveProxyBindIdentity(nilCtx, "alice"); err == nil {
		t.Fatal("expected error for nil context on ResolveProxyBindIdentity")
	}
	if _, _, err := nilDomain.ProxyBindCandidates(nilCtx, 1); err == nil {
		t.Fatal("expected error for nil context on ProxyBindCandidates")
	}
	if _, err := nilDomain.QueryDirectoryCheckpoint(t.Context()); err == nil {
		t.Fatal("expected error from nil Domain.QueryDirectoryCheckpoint")
	}

	var nilUserSess *ProxyUserSession
	if nilUserSess.Current() {
		t.Fatal("nil ProxyUserSession.Current must be false")
	}
	if _, err := nilUserSess.Search(nilCtx, nil); err == nil {
		t.Fatal("expected error from nil ProxyUserSession.Search")
	}
	if _, err := (ProxyBindCandidate{}).Bind(nilCtx, "id", "CN=x", nil); err == nil {
		t.Fatal("expected error from Bind with nil context")
	}

	var nilReadSess *ProxyReadSession
	if nilReadSess.DC() != "" || nilReadSess.Identity() != "" || nilReadSess.Current() {
		t.Fatal("nil ProxyReadSession accessors should return zero values")
	}
	if _, err := nilReadSess.Search(nilCtx, nil); err == nil {
		t.Fatal("expected error from nil ProxyReadSession.Search")
	}
	var nilMachineSess *MachineReadSession
	if nilMachineSess.Metrics() != nil {
		t.Fatal("nil MachineReadSession.Metrics must be nil")
	}
	if _, err := nilMachineSess.Search(t.Context(), nil); err == nil {
		t.Fatal("expected error from nil MachineReadSession.Search")
	}
	if _, err := nilMachineSess.SearchBounded(t.Context(), nil, 1024); err == nil {
		t.Fatal("expected error from nil MachineReadSession.SearchBounded")
	}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (&ProxyReadSession{}).Search(canceled, nil); !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("expected context.Canceled from pre-canceled ProxyReadSession.Search, got %v", err)
	}
	if _, err := (&ProxyReadSession{domain: &Domain{}}).Search(t.Context(), nil); err == nil {
		t.Fatal("expected error from ProxyReadSession with nil router")
	}

	var nilSelErr *ProxyBindSelectionError
	if nilSelErr.Unwrap() != nil || nilSelErr.EligibleBindCandidates() {
		t.Fatal("nil ProxyBindSelectionError should return zero values")
	}
	if nilDomain.ProxyCredentialGeneration() != "" || nilDomain.ProxyCredentialOutage() {
		t.Fatal("nil Domain credential helpers should return zero values")
	}
	if (&Domain{}).ProxyCredentialGeneration() != "" || (&Domain{}).ProxyCredentialOutage() {
		t.Fatal("zero-value Domain credential helpers should return zero values")
	}
}
