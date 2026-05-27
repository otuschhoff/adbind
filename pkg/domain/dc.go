package domain

import (
	"fmt"
	"sort"
	"strings"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
)

func (d *Domain) GetLdapDCs() ([]dcrouter.DC, error) {
	return d.getDCsForRole(dcrouter.DCRoleLDAP), nil
}

func (d *Domain) GetKrbDCs() ([]dcrouter.DC, error) {
	return d.getDCsForRole(dcrouter.DCRoleKRB), nil
}

func (d *Domain) GetDnsDCs() ([]dcrouter.DC, error) {
	return d.getDCsForRole(dcrouter.DCRoleDNS), nil
}

func (d *Domain) GetAllDCs() ([]dcrouter.DC, error) {
	return d.getDCsForRole(0), nil
}

func (d *Domain) DNSOnline() bool {
	d.stateMu.RLock()
	defer d.stateMu.RUnlock()
	return d.targetSatisfiedLocked(TargetDNSOnline)
}

func (d *Domain) KRBOnline() bool {
	d.stateMu.RLock()
	defer d.stateMu.RUnlock()
	return d.targetSatisfiedLocked(TargetKRBOnline)
}

func (d *Domain) getDCsForRole(role dcrouter.DCRole) []dcrouter.DC {
	if d.router == nil {
		return nil
	}
	if role == 0 {
		return append([]dcrouter.DC(nil), d.router.GetAllDCs()...)
	}
	return append([]dcrouter.DC(nil), d.router.GetAllDCsWithRole(role)...)
}

func (d *Domain) getLocalSiteLDAPClient() *dcrouter.DC {
	if d.router == nil {
		return nil
	}
	dc, ok := d.router.GetLocalSiteDcWithRole(dcrouter.DCRoleLDAP)
	if !ok {
		return nil
	}
	return &dc
}

func (d *Domain) dcSummary(dcs []dcrouter.DC) string {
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
