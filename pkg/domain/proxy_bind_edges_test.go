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
