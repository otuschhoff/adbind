package domain

import (
	"testing"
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
