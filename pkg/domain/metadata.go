package domain

import (
	"fmt"
	"os"
	"strings"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

func (d *Domain) GetNetbiosName() (string, error) {
	d.domainMetaMu.RLock()
	if cached := strings.TrimSpace(d.cachedNetbiosName); cached != "" {
		d.domainMetaMu.RUnlock()
		return cached, nil
	}
	d.domainMetaMu.RUnlock()

	var cachedName string
	if err := d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
		if cachedName != "" {
			return nil
		}
		name := strings.TrimSpace(firstNonEmpty(rec.Attributes["netbiosname"]))
		if name == "" {
			return nil
		}
		cachedName = name
		d.watchDN(rec.DN)
		return nil
	}); err != nil {
		return "", fmt.Errorf("cached NetBIOS name: %w", err)
	}
	if cachedName != "" {
		d.domainMetaMu.Lock()
		d.cachedNetbiosName = cachedName
		d.domainMetaMu.Unlock()
		return cachedName, nil
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	name, err := client.GetNetbiosName()
	if err != nil {
		return "", err
	}
	name = strings.TrimSpace(name)
	if name != "" {
		d.domainMetaMu.Lock()
		d.cachedNetbiosName = name
		d.domainMetaMu.Unlock()
	}
	return name, nil
}

func (d *Domain) GetDomainSID() (SID, error) {
	d.domainMetaMu.RLock()
	if cached := strings.TrimSpace(string(d.cachedDomainSID)); cached != "" {
		d.domainMetaMu.RUnlock()
		return SID(cached), nil
	}
	d.domainMetaMu.RUnlock()

	var cachedSID string
	if err := d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
		if cachedSID != "" {
			return nil
		}
		if !containsFold(rec.Attributes["objectclass"], "domaindns") {
			return nil
		}
		sid := strings.TrimSpace(recordSIDString(rec))
		if sid == "" {
			return nil
		}
		cachedSID = sid
		d.watchDN(rec.DN)
		return nil
	}); err != nil {
		return "", fmt.Errorf("cached domain SID: %w", err)
	}
	if cachedSID != "" {
		d.domainMetaMu.Lock()
		d.cachedDomainSID = SID(cachedSID)
		d.domainMetaMu.Unlock()
		return SID(cachedSID), nil
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	sid, err := client.GetDomainSID()
	if err != nil {
		return "", err
	}
	sid = strings.TrimSpace(sid)
	if sid != "" {
		d.domainMetaMu.Lock()
		d.cachedDomainSID = SID(sid)
		d.domainMetaMu.Unlock()
	}
	return SID(sid), nil
}

// CheckMachineAccount confirms that the domain SID and the local computer SID can be resolved.
// The handler only supplies a fallback hostname label for the rare case where os.Hostname fails.
func (d *Domain) CheckMachineAccount(hostnameFallback string) (domainSID, computerSID string, err error) {
	sid, err := d.GetDomainSID()
	if err != nil || strings.TrimSpace(string(sid)) == "" {
		return "", "", fmt.Errorf("domain SID unavailable: %w", err)
	}
	domainSID = string(sid)

	hostname, hostErr := os.Hostname()
	if hostErr != nil || strings.TrimSpace(hostname) == "" {
		hostname = strings.TrimSpace(hostnameFallback)
	}
	if hostname == "" {
		return domainSID, "", fmt.Errorf("computer hostname unavailable: %w", hostErr)
	}
	if idx := strings.Index(hostname, "."); idx != -1 {
		hostname = hostname[:idx]
	}
	hostname = strings.ToUpper(hostname)

	computerSID, err = d.GetComputerSID(hostname)
	if err != nil || strings.TrimSpace(computerSID) == "" {
		return string(domainSID), "", fmt.Errorf("computer SID unavailable: %w", err)
	}

	return string(domainSID), computerSID, nil
}
