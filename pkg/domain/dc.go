package domain

import (
	"cmp"
	"net/netip"
	"slices"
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

// GetDNSDCs returns the router's DNS controllers, with the local-site choice first if present.
func (d *Domain) GetDNSDCs() ([]AdDC, error) {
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
	slices.SortStableFunc(dcs, func(a, b AdDC) int {
		if a.LocalSite != b.LocalSite {
			if a.LocalSite {
				return -1
			}
			return 1
		}
		if d := compareFoldDomainASCII(strings.TrimSpace(a.FQDN), strings.TrimSpace(b.FQDN)); d != 0 {
			return d
		}
		if d := cmp.Compare(len(a.IPs), len(b.IPs)); d != 0 {
			return d
		}
		for idx := range a.IPs {
			if d := cmp.Compare(a.IPs[idx].String(), b.IPs[idx].String()); d != 0 {
				return d
			}
		}
		return cmp.Compare(a.Roles, b.Roles)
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
