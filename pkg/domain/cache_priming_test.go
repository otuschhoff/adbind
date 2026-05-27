package domain

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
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
