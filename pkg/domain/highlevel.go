package domain

import (
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

func (d *Domain) GetForestName() (string, error) {
	if info, ok := d.DomainInfoSnapshot(d.dnsDomain); ok {
		if info.ForestFetched {
			if forest := strings.TrimSpace(info.Forest); forest != "" {
				return forest, nil
			}
		}
	}

	client := d.pickClient()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GetForestName()
}

func (d *Domain) GetDomainGUID() (string, error) {
	if info, ok := d.DomainInfoSnapshot(d.dnsDomain); ok {
		if info.GUIDFetched {
			if guid := strings.TrimSpace(info.GUID); guid != "" {
				return guid, nil
			}
		}
	}

	client := d.pickClient()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GetDomainGUID(d.dnsDomain)
}

func (d *Domain) ListSites() ([]string, error) {
	if info, ok := d.DomainInfoSnapshot(d.dnsDomain); ok {
		if !info.SitesLastScan.IsZero() {
			return append([]string(nil), info.Sites...), nil
		}
	}

	client := d.pickClient()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.ListSites()
}

func (d *Domain) GetTrustedDomainGUID(dnsDomain string) (string, error) {
	key := normalizeDomainKey(dnsDomain)
	if key == "" {
		return "", fmt.Errorf("trusted domain is required")
	}

	if info, ok := d.DomainInfoSnapshot(key); ok {
		if info.GUIDFetched {
			if guid := strings.TrimSpace(info.GUID); guid != "" {
				return guid, nil
			}
		}
	}

	client := d.pickClient()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GetTrustedDomainGUID(key)
}

func (d *Domain) GetTrustedDomainSites(dnsDomain string) ([]string, error) {
	key := normalizeDomainKey(dnsDomain)
	if key == "" {
		return nil, fmt.Errorf("trusted domain is required")
	}

	if info, ok := d.DomainInfoSnapshot(key); ok {
		if !info.SitesLastScan.IsZero() {
			return append([]string(nil), info.Sites...), nil
		}
	}

	client := d.pickClient()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GetTrustedDomainSites(key)
}

func (d *Domain) ListSiteSubnets() ([]ldapclient.SiteSubnet, error) {
	client := d.pickClient()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.ListSiteSubnets()
}

func (d *Domain) ListTrustedDomains() ([]ldapclient.TrustedDomainInfo, error) {
	client := d.pickClient()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.ListTrustedDomains()
}

func (d *Domain) GetAllUsers() ([]*ldapattr.UserInfo, error) {
	users := make([]*ldapattr.UserInfo, 0)
	_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
		attrs := rec.Attributes
		if attrs == nil {
			return nil
		}
		if !containsFold(attrs["objectclass"], "user") {
			return nil
		}
		if firstNonEmpty(attrs["samaccountname"]) == "" {
			return nil
		}
		user := recordToUser(rec)
		if user == nil || strings.TrimSpace(user.Username) == "" {
			return nil
		}
		users = append(users, user)
		return nil
	})
	return users, nil
}

func (d *Domain) GetAllGroups() ([]*ldapattr.GroupInfo, error) {
	groups := make([]*ldapattr.GroupInfo, 0)
	_ = ldapcache.IterateObjectRecords(func(rec ldapcache.ObjectRecord) error {
		attrs := rec.Attributes
		if attrs == nil {
			return nil
		}
		if !containsFold(attrs["objectclass"], "group") {
			return nil
		}
		if firstNonEmpty(attrs["samaccountname"]) == "" {
			return nil
		}
		grp := recordToGroup(rec)
		if grp == nil || strings.TrimSpace(grp.Name) == "" {
			return nil
		}
		groups = append(groups, grp)
		return nil
	})
	return groups, nil
}
