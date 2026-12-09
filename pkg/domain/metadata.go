package domain

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

func (d *Domain) cachedDomainMetadata(attribute string) (string, bool, error) {
	check := d.QueryFence()
	var value string
	found := false
	err := d.iterateCachedObjects(func(record ldapcache.ObjectRecord) error {
		if !d.isDomainMetadataCandidate(record, attribute) {
			return nil
		}
		entry := recordToEntry(record)
		var current string
		var err error
		if attribute == schema.AttrObjectSID {
			current, err = ldapattr.EntrySID(entry)
		} else {
			current, err = ldapattr.SingleAttribute(entry, attribute)
		}
		if err != nil {
			return fmt.Errorf("decode cached domain metadata: %w", err)
		}
		if found {
			return &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrAmbiguousMapping}
		}
		current = strings.TrimSpace(current)
		if current == "" {
			return &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrInvalidMapping}
		}
		value, found = current, true
		return nil
	})
	if err != nil {
		return "", false, withIdentityStoreContextCause(d.queryContext(), err)
	}
	if err := check(); err != nil {
		return "", false, err
	}
	return value, found, nil
}

func (d *Domain) isDomainMetadataCandidate(record ldapcache.ObjectRecord, attribute string) bool {
	switch attribute {
	case schema.AttrObjectSID:
		return containsFold(record.Attributes["objectclass"], "domainDNS")
	case "netBIOSName":
		dns := firstNonEmpty(record.Attributes["dnsroot"])
		return (dns == "" || strings.EqualFold(dns, d.dnsDomain)) && len(record.Attributes["netbiosname"]) != 0
	default:
		return true
	}
}

// GetNetbiosName returns the joined domain's non-empty NetBIOS name, using
// cached metadata when present and LDAP on a cache miss.
func (d *Domain) GetNetbiosName() (string, error) {
	if err := ldapContextError(d.queryContext()); err != nil {
		return "", err
	}
	name, found, err := d.cachedDomainMetadata("netBIOSName")
	if err != nil {
		return "", fmt.Errorf("cached NetBIOS name: %w", err)
	}
	if !found {
		read, readErr := withLDAPFailoverTimed(d, "NetBIOS metadata", "", func(client *ldapclient.ADClient) (string, error) {
			return client.GetNetbiosName()
		})
		if readErr != nil {
			return "", readErr
		}
		name = read.value
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", &ldapattr.MappingError{Attribute: "netBIOSName", Kind: ldapattr.ErrMissingMapping}
	}
	d.domainMetaMu.Lock()
	defer d.domainMetaMu.Unlock()
	if err := ldapContextError(d.queryContext()); err != nil {
		return "", err
	}
	d.cachedNetbiosName = name
	return name, nil
}

// GetDomainSID returns the joined domain's canonical SID, using cached
// metadata when present and LDAP on a cache miss.
func (d *Domain) GetDomainSID() (SID, error) {
	if err := ldapContextError(d.queryContext()); err != nil {
		return "", err
	}
	sid, found, err := d.cachedDomainMetadata(schema.AttrObjectSID)
	if err != nil {
		return "", fmt.Errorf("cached domain SID: %w", err)
	}
	if !found {
		read, readErr := withLDAPFailoverTimed(d, "domain SID metadata", "", func(client *ldapclient.ADClient) (string, error) {
			return client.GetDomainSID()
		})
		if readErr != nil {
			return "", readErr
		}
		sid = read.value
	}
	sid, err = ldapattr.CanonicalSID(strings.TrimSpace(sid))
	if err != nil {
		return "", fmt.Errorf("validate domain metadata SID: %w", err)
	}
	d.domainMetaMu.Lock()
	defer d.domainMetaMu.Unlock()
	if err := ldapContextError(d.queryContext()); err != nil {
		return "", err
	}
	d.cachedDomainSID = SID(sid)
	return SID(sid), nil
}

// CheckMachineAccount is discovery metadata, not a machine-password check.
func (d *Domain) CheckMachineAccount(hostnameFallback string) (string, string, error) {
	sid, err := d.GetDomainSID()
	if err != nil {
		return "", "", fmt.Errorf("domain SID unavailable: %w", err)
	}
	domainSID := string(sid)
	hostname, hostErr := os.Hostname()
	if hostErr != nil || strings.TrimSpace(hostname) == "" {
		hostname = strings.TrimSpace(hostnameFallback)
	}
	if hostname == "" {
		return domainSID, "", errors.New("computer hostname unavailable")
	}
	if idx := strings.Index(hostname, "."); idx != -1 {
		hostname = hostname[:idx]
	}
	computerSID, err := d.GetComputerSID(strings.ToUpper(hostname))
	if err != nil {
		return domainSID, "", fmt.Errorf("computer SID unavailable: %w", err)
	}
	if computerSID == "" {
		return domainSID, "", &ldapattr.MappingError{Attribute: schema.AttrObjectSID, Kind: ldapattr.ErrMissingMapping}
	}
	return domainSID, computerSID, nil
}
