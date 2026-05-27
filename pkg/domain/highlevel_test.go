package domain

import (
	"testing"
	"time"
)

func TestGetForestNameCacheFirstNoClient(t *testing.T) {
	d := &Domain{
		dnsDomain: "example.com",
		domainInfoCache: map[string]*DomainInfo{
			"example.com": {
				Forest:        "example.com",
				ForestFetched: true,
			},
		},
	}

	forest, err := d.GetForestName()
	if err != nil {
		t.Fatalf("GetForestName returned error: %v", err)
	}
	if forest != "example.com" {
		t.Fatalf("GetForestName = %q, want %q", forest, "example.com")
	}
}

func TestGetDomainGUIDCacheFirstNoClient(t *testing.T) {
	d := &Domain{
		dnsDomain: "example.com",
		domainInfoCache: map[string]*DomainInfo{
			"example.com": {
				GUID:        "12345678-1234-1234-1234-1234567890ab",
				GUIDFetched: true,
			},
		},
	}

	guid, err := d.GetDomainGUID()
	if err != nil {
		t.Fatalf("GetDomainGUID returned error: %v", err)
	}
	if guid != "12345678-1234-1234-1234-1234567890ab" {
		t.Fatalf("GetDomainGUID = %q, want %q", guid, "12345678-1234-1234-1234-1234567890ab")
	}
}

func TestListSitesCacheFirstNoClient(t *testing.T) {
	d := &Domain{
		dnsDomain: "example.com",
		domainInfoCache: map[string]*DomainInfo{
			"example.com": {
				Sites:         []string{"Default-First-Site-Name", "Branch-Site"},
				SitesLastScan: time.Now().UTC(),
			},
		},
	}

	sites, err := d.ListSites()
	if err != nil {
		t.Fatalf("ListSites returned error: %v", err)
	}
	if len(sites) != 2 || sites[0] != "Default-First-Site-Name" || sites[1] != "Branch-Site" {
		t.Fatalf("ListSites = %#v, want %#v", sites, []string{"Default-First-Site-Name", "Branch-Site"})
	}
}

func TestGetForestNameNoCacheNoClientErrors(t *testing.T) {
	d := &Domain{dnsDomain: "example.com", domainInfoCache: map[string]*DomainInfo{}}
	if _, err := d.GetForestName(); err == nil {
		t.Fatalf("GetForestName expected error without cache or client")
	}
}
