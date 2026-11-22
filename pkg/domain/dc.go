package domain

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
)

// GetLdapDCs returns the router's LDAP controllers, with the local-site choice first if present.
func (d *Domain) GetLdapDCs() ([]AdDC, error) {
	return d.getDCsForRole(dcrouter.DCRoleLDAP), nil
}

// GetKrbDCs returns the router's Kerberos controllers, with the local-site choice first if present.
func (d *Domain) GetKrbDCs() ([]AdDC, error) {
	return d.getDCsForRole(dcrouter.DCRoleKRB), nil
}

// GetDnsDCs returns the router's DNS controllers, with the local-site choice first if present.
func (d *Domain) GetDnsDCs() ([]AdDC, error) {
	return d.getDCsForRole(dcrouter.DCRoleDNS), nil
}

// GetAllDCs returns known controllers without filtering by role, with the local-site choice first if present.
func (d *Domain) GetAllDCs() ([]AdDC, error) {
	return d.getDCsForRole(0), nil
}

// DNSOnline reports whether the domain currently satisfies its DNS readiness target.
func (d *Domain) DNSOnline() bool {
	d.stateMu.RLock()
	defer d.stateMu.RUnlock()
	return d.targetSatisfiedLocked(TargetDNSOnline)
}

// KRBOnline reports whether the domain currently satisfies its Kerberos readiness target.
func (d *Domain) KRBOnline() bool {
	d.stateMu.RLock()
	defer d.stateMu.RUnlock()
	return d.targetSatisfiedLocked(TargetKRBOnline)
}

func (d *Domain) getDCsForRole(role dcrouter.DCRole) []AdDC {
	if d.router == nil {
		return nil
	}

	localSiteFQDN := ""
	if localDC, ok := d.router.GetLocalSiteDcWithRole(0); ok {
		localSiteFQDN = strings.ToLower(strings.TrimSpace(localDC.FQDN))
	}

	var snapshot []dcrouter.DC
	if role == 0 {
		snapshot = append([]dcrouter.DC(nil), d.router.GetAllDCs()...)
	} else {
		snapshot = append([]dcrouter.DC(nil), d.router.GetAllDCsWithRole(role)...)
	}

	result := make([]AdDC, 0, len(snapshot))
	for _, dc := range snapshot {
		result = append(result, toAdDC(dc, localSiteFQDN))
	}
	stableSortAdDCs(result)
	return result
}

func stableSortAdDCs(dcs []AdDC) {
	sort.SliceStable(dcs, func(i, j int) bool {
		if dcs[i].LocalSite != dcs[j].LocalSite {
			return dcs[i].LocalSite
		}

		fqdnI := strings.ToLower(strings.TrimSpace(dcs[i].FQDN))
		fqdnJ := strings.ToLower(strings.TrimSpace(dcs[j].FQDN))
		if fqdnI != fqdnJ {
			return fqdnI < fqdnJ
		}

		if len(dcs[i].IPs) != len(dcs[j].IPs) {
			return len(dcs[i].IPs) < len(dcs[j].IPs)
		}

		for idx := 0; idx < len(dcs[i].IPs); idx++ {
			ipI := dcs[i].IPs[idx].String()
			ipJ := dcs[j].IPs[idx].String()
			if ipI != ipJ {
				return ipI < ipJ
			}
		}

		return dcs[i].Roles < dcs[j].Roles
	})
}

func toAdDC(dc dcrouter.DC, localSiteFQDN string) AdDC {
	fqdn := strings.TrimSpace(dc.FQDN)
	return AdDC{
		FQDN:      fqdn,
		IPs:       append([]netip.Addr(nil), dc.IPs...),
		Roles:     dc.Roles,
		LocalSite: strings.EqualFold(fqdn, localSiteFQDN),
	}
}

func (d *Domain) getLocalSiteLDAPClient() *AdDC {
	if d.router == nil {
		return nil
	}
	dc, ok := d.router.GetLocalSiteDcWithRole(dcrouter.DCRoleLDAP)
	if !ok {
		return nil
	}
	converted := toAdDC(dc, strings.ToLower(strings.TrimSpace(dc.FQDN)))
	return &converted
}

func (d *Domain) dcSummary(dcs []AdDC) string {
	if len(dcs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(dcs))
	for _, dc := range dcs {
		parts = append(parts, fmt.Sprintf("%s:%v", dc.FQDN, dc.IPs))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}
