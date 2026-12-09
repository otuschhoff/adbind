package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/internal/domainname"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

// WinbindDomainSummary contains the values required to encode a DOMAIN_INFO response.
type WinbindDomainSummary struct {
	NetbiosName string
	DNSDomain   string
	DomainSID   string
}

// DsGetDCNameResult contains the values required to encode a DSGETDCNAME response.
type DsGetDCNameResult struct {
	RequestedDomain string
	Info            Info
	DC              CachedDC
}

// ResolveWinbindDomainSummary builds domain metadata for WINBINDD_DOMAIN_INFO.
func (d *Domain) ResolveWinbindDomainSummary(netbiosFallback string) WinbindDomainSummary {
	if d == nil {
		return WinbindDomainSummary{}
	}

	netbiosName := strings.TrimSpace(netbiosFallback)
	if name, err := d.GetNetbiosName(); err == nil && strings.TrimSpace(name) != "" {
		netbiosName = strings.TrimSpace(name)
	}

	domainSID := ""
	if sid, err := d.GetDomainSID(); err == nil {
		domainSID = strings.TrimSpace(string(sid))
	}

	return WinbindDomainSummary{
		NetbiosName: netbiosName,
		DNSDomain:   strings.ToUpper(d.dnsDomain),
		DomainSID:   domainSID,
	}
}

// ResolveDsGetDCName gathers and normalizes lookup data for WINBINDD_DSGETDCNAME.
func (d *Domain) ResolveDsGetDCName(domainRequested, netbiosOverride string) (DsGetDCNameResult, error) {
	if d == nil {
		return DsGetDCNameResult{}, errors.New("domain object is required")
	}

	requested := strings.TrimSpace(domainRequested)
	if requested == "" {
		requested = d.dnsDomain
	}
	if requested == "" {
		return DsGetDCNameResult{}, errors.New("no domain specified")
	}

	normalized := d.NormalizeDomainForLookup(requested, netbiosOverride)
	info := d.GetDomainInfo(normalized)
	if strings.TrimSpace(info.Forest) == "" {
		info.Forest = normalized
		if info.Forest == "" {
			info.Forest = d.dnsDomain
		}
	}

	dcs := d.GetDCs(requested, netbiosOverride)
	if len(dcs) == 0 {
		return DsGetDCNameResult{}, fmt.Errorf("no DC information available for domain: %s", normalized)
	}

	return DsGetDCNameResult{
		RequestedDomain: requested,
		Info:            info,
		DC:              dcs[0],
	}, nil
}

// GetForestName returns the joined domain's forest name, preferring a non-empty
// scanned value and falling back to LDAP.
func (d *Domain) GetForestName() (string, error) {
	if info, ok := d.DomainInfoSnapshot(d.dnsDomain); ok {
		if info.ForestFetched {
			if forest := strings.TrimSpace(info.Forest); forest != "" {
				return forest, nil
			}
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	forest, err := client.GetForestName()
	if err != nil {
		return forest, fmt.Errorf("read forest name from LDAP after snapshot miss: %w", err)
	}
	return forest, nil
}

// GetDomainGUID returns the joined domain's GUID, preferring a non-empty
// scanned value and falling back to LDAP.
func (d *Domain) GetDomainGUID() (GUID, error) {
	if info, ok := d.DomainInfoSnapshot(d.dnsDomain); ok {
		if info.GUIDFetched {
			if guid := strings.TrimSpace(info.GUID); guid != "" {
				return GUID(guid), nil
			}
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	guid, err := client.GetDomainGUID(d.dnsDomain)
	if err != nil {
		return "", fmt.Errorf("read local domain GUID from LDAP: %w", err)
	}
	return GUID(strings.TrimSpace(guid)), nil
}

// GetSites wraps the non-blank names from ListSites as name-only site records.
func (d *Domain) GetSites() ([]AdSite, error) {
	names, err := d.ListSites()
	if err != nil {
		return nil, err
	}
	result := make([]AdSite, 0, len(names))
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		result = append(result, AdSite{Name: name})
	}
	return result, nil
}

// ListSites returns site names from the joined domain's latest scan, if any,
// or queries LDAP when no scan is recorded.
func (d *Domain) ListSites() ([]string, error) {
	if info, ok := d.DomainInfoSnapshot(d.dnsDomain); ok {
		if !info.SitesLastScan.IsZero() {
			return append([]string(nil), info.Sites...), nil
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	sites, err := client.ListSites()
	if err != nil {
		return sites, fmt.Errorf("read unscanned domain sites from LDAP: %w", err)
	}
	return sites, nil
}

// GetTrustedDomainGUID resolves a trusted domain's GUID by DNS name, preferring
// a non-empty scanned value and falling back to LDAP.
func (d *Domain) GetTrustedDomainGUID(dnsDomain string) (GUID, error) {
	key := domainname.Normalize(dnsDomain)
	if key == "" {
		return "", errors.New("trusted domain is required")
	}

	if info, ok := d.DomainInfoSnapshot(key); ok {
		if info.GUIDFetched {
			if guid := strings.TrimSpace(info.GUID); guid != "" {
				return GUID(guid), nil
			}
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	guid, err := client.GetTrustedDomainGUID(key)
	if err != nil {
		return "", fmt.Errorf("read trusted domain GUID from LDAP: %w", err)
	}
	return GUID(strings.TrimSpace(guid)), nil
}

// GetTrustedDomainSites returns the named trusted domain's scanned site names,
// or queries LDAP when no scan is recorded.
func (d *Domain) GetTrustedDomainSites(dnsDomain string) ([]string, error) {
	key := domainname.Normalize(dnsDomain)
	if key == "" {
		return nil, errors.New("trusted domain is required")
	}

	if info, ok := d.DomainInfoSnapshot(key); ok {
		if !info.SitesLastScan.IsZero() {
			return append([]string(nil), info.Sites...), nil
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	sites, err := client.GetTrustedDomainSites(key)
	if err != nil {
		return sites, fmt.Errorf("read unscanned trusted domain sites from LDAP: %w", err)
	}
	return sites, nil
}

// GetDomainInfo reads a metadata snapshot and tries to fill missing GUID,
// forest, and site data. Lookup failures can leave the result incomplete.
func (d *Domain) GetDomainInfo(dnsDomain string) Info {
	key := domainname.Normalize(dnsDomain)
	if key == "" {
		return Info{}
	}

	info, _ := d.DomainInfoSnapshot(key)
	joined := key == domainname.Normalize(d.dnsDomain)

	if !info.GUIDFetched || strings.TrimSpace(info.GUID) == "" {
		guid, err := d.domainInfoGUID(key, joined)
		if err == nil && guid != "" {
			info.GUID = string(guid)
			info.GUIDFetched = true
		}
	}

	if !info.ForestFetched || strings.TrimSpace(info.Forest) == "" {
		forest := d.domainInfoForest(key, joined)
		if forest != "" {
			info.Forest = forest
			info.ForestFetched = true
		}
	}

	if info.SitesLastScan.IsZero() {
		sites, err := d.domainInfoSites(key, joined)
		if err == nil && len(sites) > 0 {
			info.Sites = sites
			info.SitesLastScan = time.Now().UTC()
		}
	}

	return info
}

func (d *Domain) domainInfoGUID(key string, joined bool) (GUID, error) {
	if joined {
		return d.GetDomainGUID()
	}
	return d.GetTrustedDomainGUID(key)
}

func (d *Domain) domainInfoSites(key string, joined bool) ([]string, error) {
	if joined {
		return d.ListSites()
	}
	return d.GetTrustedDomainSites(key)
}

func (d *Domain) domainInfoForest(key string, joined bool) string {
	forest, err := d.GetForestName()
	if err != nil || forest == "" {
		return ""
	}
	if !joined && !strings.HasSuffix(strings.ToLower(key), strings.ToLower(forest)) {
		return key
	}
	return forest
}

// ListSiteSubnets reads site-to-subnet mappings from a selected LDAP client.
// It returns an error if no client is available.
func (d *Domain) ListSiteSubnets() ([]ldapclient.SiteSubnet, error) {
	client, release := d.pickClient()
	defer release()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	subnets, err := client.ListSiteSubnets()
	if err != nil {
		return subnets, fmt.Errorf("read LDAP site subnets: %w", err)
	}
	return subnets, nil
}

// GetSubnets converts the mappings from ListSiteSubnets to site names and CIDR
// strings, using an empty CIDR for a missing subnet.
func (d *Domain) GetSubnets() ([]AdSubnet, error) {
	subnets, err := d.ListSiteSubnets()
	if err != nil {
		return nil, err
	}
	result := make([]AdSubnet, 0, len(subnets))
	for _, s := range subnets {
		cidr := ""
		if s.Subnet != nil {
			cidr = s.Subnet.String()
		}
		result = append(result, AdSubnet{Site: s.Site, CIDR: cidr})
	}
	return result, nil
}

// ListTrustedDomains queries a selected LDAP client for trusted-domain records.
// It returns an error if no client is available.
func (d *Domain) ListTrustedDomains() ([]ldapclient.TrustedDomainInfo, error) {
	client, release := d.pickClient()
	defer release()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	trusts, err := client.ListTrustedDomains()
	if err != nil {
		return trusts, fmt.Errorf("read LDAP trusted domains: %w", err)
	}
	return trusts, nil
}

// GetAllUsers is equivalent to ListUsers; it does not certify inventory completeness.
func (d *Domain) GetAllUsers() ([]*ldapattr.UserInfo, error) {
	return d.ListUsers()
}

// GetAllGroups is equivalent to ListGroups; it does not certify inventory completeness.
func (d *Domain) GetAllGroups() ([]*ldapattr.GroupInfo, error) {
	return d.ListGroups()
}
