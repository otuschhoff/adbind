package domain

import (
	"testing"
	"time"
)

func TestGetForestNameCacheFirstNoClient(t *testing.T) {
	d := &Domain{
		domainState: &domainState{
			dnsDomain: "example.com",
			domainInfoCache: map[string]*DomainInfo{
				"example.com": {
					Forest:        "example.com",
					ForestFetched: true,
				},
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
		domainState: &domainState{
			dnsDomain: "example.com",
			domainInfoCache: map[string]*DomainInfo{
				"example.com": {
					GUID:        "12345678-1234-1234-1234-1234567890ab",
					GUIDFetched: true,
				},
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
		domainState: &domainState{
			dnsDomain: "example.com",
			domainInfoCache: map[string]*DomainInfo{
				"example.com": {
					Sites:         []string{"Default-First-Site-Name", "Branch-Site"},
					SitesLastScan: time.Now().UTC(),
				},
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
	d := &Domain{domainState: &domainState{dnsDomain: "example.com", domainInfoCache: map[string]*DomainInfo{}}}
	if _, err := d.GetForestName(); err == nil {
		t.Fatalf("GetForestName expected error without cache or client")
	}
}

func TestGetTrustedDomainGUIDCacheFirstNoClient(t *testing.T) {
	d := &Domain{
		domainState: &domainState{
			dnsDomain: "example.com",
			domainInfoCache: map[string]*DomainInfo{
				"child.example.com": {
					GUID:        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
					GUIDFetched: true,
				},
			},
		},
	}

	guid, err := d.GetTrustedDomainGUID("child.example.com")
	if err != nil {
		t.Fatalf("GetTrustedDomainGUID returned error: %v", err)
	}
	if guid != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" {
		t.Fatalf("GetTrustedDomainGUID = %q, want %q", guid, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	}
}

func TestGetTrustedDomainSitesCacheFirstNoClient(t *testing.T) {
	d := &Domain{
		domainState: &domainState{
			dnsDomain: "example.com",
			domainInfoCache: map[string]*DomainInfo{
				"child.example.com": {
					Sites:         []string{"Child-Site-A", "Child-Site-B"},
					SitesLastScan: time.Now().UTC(),
				},
			},
		},
	}

	sites, err := d.GetTrustedDomainSites("child.example.com")
	if err != nil {
		t.Fatalf("GetTrustedDomainSites returned error: %v", err)
	}
	if len(sites) != 2 || sites[0] != "Child-Site-A" || sites[1] != "Child-Site-B" {
		t.Fatalf("GetTrustedDomainSites = %#v, want %#v", sites, []string{"Child-Site-A", "Child-Site-B"})
	}
}

func TestGetTrustedDomainGUIDInvalidDomain(t *testing.T) {
	d := &Domain{domainState: &domainState{dnsDomain: "example.com", domainInfoCache: map[string]*DomainInfo{}}}
	if _, err := d.GetTrustedDomainGUID("   "); err == nil {
		t.Fatalf("GetTrustedDomainGUID expected validation error for blank domain")
	}
}

func TestGetDomainInfoReturnsSnapshot(t *testing.T) {
	lastScan := time.Now().UTC()
	d := &Domain{
		domainState: &domainState{
			dnsDomain: "example.com",
			domainInfoCache: map[string]*DomainInfo{
				"example.com": {
					GUID:          "11111111-2222-3333-4444-555555555555",
					GUIDFetched:   true,
					Forest:        "example.com",
					ForestFetched: true,
					Sites:         []string{"SiteA"},
					ClientSite:    "SiteA",
					SitesLastScan: lastScan,
				},
			},
		},
	}

	info := d.GetDomainInfo("example.com")
	if !info.GUIDFetched || info.GUID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("GetDomainInfo GUID = %#v", info)
	}
	if !info.ForestFetched || info.Forest != "example.com" {
		t.Fatalf("GetDomainInfo Forest = %#v", info)
	}
	if len(info.Sites) != 1 || info.Sites[0] != "SiteA" {
		t.Fatalf("GetDomainInfo Sites = %#v", info.Sites)
	}
	if info.ClientSite != "SiteA" {
		t.Fatalf("GetDomainInfo ClientSite = %q, want %q", info.ClientSite, "SiteA")
	}
	if info.SitesLastScan.IsZero() {
		t.Fatalf("GetDomainInfo SitesLastScan should be set")
	}
}

func TestGetDomainInfoBlankDomain(t *testing.T) {
	d := &Domain{domainState: &domainState{dnsDomain: "example.com", domainInfoCache: map[string]*DomainInfo{}}}
	info := d.GetDomainInfo("   ")
	if info.GUID != "" || info.Forest != "" || len(info.Sites) != 0 || info.ClientSite != "" || info.GUIDFetched || info.ForestFetched || !info.SitesLastScan.IsZero() {
		t.Fatalf("GetDomainInfo(blank) = %#v, want empty values", info)
	}
}
