package domain

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestUpsertDomainInfoCopiesSites(t *testing.T) {
	d := &Domain{
		domainInfoCache: make(map[string]*DomainInfo),
	}

	sites := []string{"SiteA", "SiteB"}
	d.UpsertDomainInfo("example.com", DomainInfo{
		GUID:          "11111111-2222-3333-4444-555555555555",
		GUIDFetched:   true,
		Forest:        "example.com",
		ForestFetched: true,
		Sites:         sites,
	})

	// Mutate caller slice after upsert and ensure cache remains stable.
	sites[0] = "Mutated"

	info, ok := d.DomainInfoSnapshot("example.com")
	if !ok {
		t.Fatalf("DomainInfoSnapshot should exist after UpsertDomainInfo")
	}
	if len(info.Sites) != 2 || info.Sites[0] != "SiteA" {
		t.Fatalf("cached sites were mutated unexpectedly: %#v", info.Sites)
	}
}

func TestUpsertDomainDCsCopiesEntries(t *testing.T) {
	d := &Domain{
		dcCache: make(map[string][]CachedDC),
	}

	entries := []CachedDC{{Name: "dc1.example.com", IP: "192.0.2.10"}}
	d.UpsertDomainDCs("example.com", entries)

	// Mutate caller slice after upsert and ensure cache remains stable.
	entries[0].Name = "mutated.example.com"

	cached := d.DCSnapshot("example.com")
	if len(cached) != 1 {
		t.Fatalf("DCSnapshot len=%d, want 1", len(cached))
	}
	if cached[0].Name != "dc1.example.com" {
		t.Fatalf("cached DC entry was mutated unexpectedly: %#v", cached[0])
	}
}

func TestUpsertTrustedDomainsCopiesEntries(t *testing.T) {
	d := &Domain{}

	entries := []ldapclient.TrustedDomainInfo{{Domain: "CHILD", DNSDomain: "child.example.com", Online: true}}
	d.UpsertTrustedDomains(entries)

	// Mutate caller slice after upsert and ensure cache remains stable.
	entries[0].DNSDomain = "mutated.example.com"

	cached := d.TrustedDomainsSnapshot()
	if len(cached) != 1 {
		t.Fatalf("TrustedDomainsSnapshot len=%d, want 1", len(cached))
	}
	if cached[0].DNSDomain != "child.example.com" {
		t.Fatalf("trusted domain entry was mutated unexpectedly: %#v", cached[0])
	}
}

func TestGetDCsUsesTrustedDomainNormalization(t *testing.T) {
	d := &Domain{
		dnsDomain: "testdomain.local",
		dcCache:   make(map[string][]CachedDC),
	}

	d.UpsertTrustedDomains([]ldapclient.TrustedDomainInfo{{Domain: "CHILD", DNSDomain: "child.testdomain.local", Online: true}})
	d.UpsertDomainDCs("child.testdomain.local", []CachedDC{{Name: "dc1.child.testdomain.local", IP: "192.0.2.20"}})

	dcs := d.GetDCs("CHILD", "TESTDOMAIN")
	if len(dcs) != 1 {
		t.Fatalf("GetDCs len=%d, want 1", len(dcs))
	}
	if dcs[0].Name != "dc1.child.testdomain.local" || dcs[0].IP != "192.0.2.20" {
		t.Fatalf("GetDCs returned %#v, want child DC entry", dcs[0])
	}
}

func TestListTrustedDomainsForWinbindBuildsOrderedEntries(t *testing.T) {
	_ = persist.CloseGlobal()
	defer persist.CloseGlobal()
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	d := &Domain{dnsDomain: "testdomain.local", watchedDN: make(map[string]struct{})}
	d.UpsertObjectRecord("CN=domain,DC=testdomain,DC=local", map[string][]string{
		"objectClass": []string{"top", "domainDNS"},
		"netbiosname": []string{"TESTDOMAIN"},
		"objectSid":   []string{"S-1-5-21-5-7-6-400"},
	})
	d.UpsertTrustedDomains([]ldapclient.TrustedDomainInfo{
		{Domain: "CHILD1", DNSDomain: "child1.testdomain.local", TrustType: "Routed (via OLD)", Online: true},
		{Domain: "CHILD2", DNSDomain: "child2.testdomain.local", TrustType: "External", Online: false},
	})

	entries := d.ListTrustedDomainsForWinbind("TESTDOMAIN", "S-1-5-21-5-7-6-999")
	if len(entries) != 5 {
		t.Fatalf("ListTrustedDomainsForWinbind len=%d, want 5", len(entries))
	}

	if entries[0].Domain != "BUILTIN" || entries[0].SID != "S-1-5-32" {
		t.Fatalf("entries[0] = %#v, want BUILTIN entry", entries[0])
	}

	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		t.Fatalf("os.Hostname() = %q, %v", hostname, err)
	}
	hostname = strings.ToUpper(strings.Split(hostname, ".")[0])
	if entries[1].Domain != hostname || entries[1].SID != "S-1-5-21-5-7-6-999" || !entries[1].Forest {
		t.Fatalf("entries[1] = %#v, want local machine entry for %q", entries[1], hostname)
	}

	if entries[2].Domain != "TESTDOMAIN" || entries[2].DNSDomain != "testdomain.local" || entries[2].SID != "S-1-5-21-5-7-6-400" {
		t.Fatalf("entries[2] = %#v, want joined domain entry", entries[2])
	}

	if entries[3].Domain != "CHILD1" || entries[3].TrustType != "Routed (via TESTDOMAIN)" || !entries[3].Online {
		t.Fatalf("entries[3] = %#v, want online trusted entry", entries[3])
	}
	if entries[4].Domain != "CHILD2" || entries[4].Online {
		t.Fatalf("entries[4] = %#v, want offline trusted entry", entries[4])
	}
}

func TestCheckMachineAccountUsesCachedSIDs(t *testing.T) {
	_ = persist.CloseGlobal()
	defer persist.CloseGlobal()
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	d := &Domain{dnsDomain: "testdomain.local", watchedDN: make(map[string]struct{})}
	d.UpsertObjectRecord("DC=testdomain,DC=local", map[string][]string{
		"objectClass": []string{"top", "domainDNS"},
		"objectSid":   []string{"S-1-5-21-5-7-6-400"},
	})

	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		t.Fatalf("os.Hostname() = %q, %v", hostname, err)
	}
	shortHostname := hostname
	if idx := strings.Index(shortHostname, "."); idx != -1 {
		shortHostname = shortHostname[:idx]
	}
	shortHostname = strings.ToUpper(shortHostname)
	d.UpsertObjectRecord("CN="+shortHostname+",CN=Computers,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    []string{"top", "computer"},
		"sAMAccountName": []string{shortHostname + "$"},
		"objectSid":      []string{"S-1-5-21-5-7-6-401"},
		"dNSHostName":    []string{strings.ToLower(shortHostname) + ".testdomain.local"},
	})

	domainSID, computerSID, err := d.CheckMachineAccount("TESTDOMAIN")
	if err != nil {
		t.Fatalf("CheckMachineAccount returned error: %v", err)
	}
	if domainSID != "S-1-5-21-5-7-6-400" {
		t.Fatalf("domainSID = %q, want %q", domainSID, "S-1-5-21-5-7-6-400")
	}
	if computerSID != "S-1-5-21-5-7-6-401" {
		t.Fatalf("computerSID = %q, want %q", computerSID, "S-1-5-21-5-7-6-401")
	}
}
