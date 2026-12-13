package directory

import (
	"context"
	"fmt"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

const (
	attrDSServiceName = "dsServiceName"
	attrMSDSIsRODC    = "msDS-isRODC"
	rdnNTDSSettings   = "NTDS Settings"
)

// ControllerRoleInfo proves the actual directory service role (writable DC vs
// RODC) of a pinned controller by reading RootDSE dsServiceName and the
// constructed msDS-isRODC attribute on its nTDSDSA object over the same pin.
type ControllerRoleInfo struct {
	Host       string
	SettingsDN string
	IsRODC     bool
}

// VerifyControllerRole queries RootDSE and the controller's nTDSDSA object
// over q to prove that the connected endpoint serves domainBase, matches
// expectedHost (case-insensitive FQDN), and reports a valid msDS-isRODC value.
func VerifyControllerRole(
	ctx context.Context,
	q Querier,
	domainBase, expectedHost string,
) (ControllerRoleInfo, error) {
	if ctx == nil || isNilInterface(q) {
		return ControllerRoleInfo{}, fmt.Errorf("verify controller role: %w: context and querier required", ErrMalformed)
	}
	domainDN, err := adldap.ParseDN(strings.TrimSpace(domainBase))
	if err != nil {
		return ControllerRoleInfo{}, fmt.Errorf("verify controller role domain base: %w", ErrMalformed)
	}
	wantHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(expectedHost), "."))
	if wantHost == "" {
		return ControllerRoleInfo{}, fmt.Errorf("verify controller role: %w: expectedHost required", ErrMalformed)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ControllerRoleInfo{}, fmt.Errorf("start verify controller role: %w", ctxErr)
	}

	rootRows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       "",
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       filterAllObjects,
		Attributes:   []string{"defaultNamingContext", "dnsHostName", attrDSServiceName, "configurationNamingContext"},
	})
	if err != nil {
		return ControllerRoleInfo{}, fmt.Errorf("query rootdse for controller role: %w", err)
	}
	settingsDN, err := validateControllerRootDSE(rootRows, domainDN, wantHost)
	if err != nil {
		return ControllerRoleInfo{}, err
	}

	dsaRows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       settingsDN.String(),
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       "(objectClass=nTDSDSA)",
		Attributes:   []string{attrMSDSIsRODC},
	})
	if err != nil {
		return ControllerRoleInfo{}, fmt.Errorf("query nTDSDSA msDS-isRODC: %w", err)
	}
	if len(dsaRows) != 1 || !equalCanonicalDN(dsaRows[0].DN, settingsDN.String()) {
		return ControllerRoleInfo{}, fmt.Errorf("verify controller role: %w: nTDSDSA object not returned", ErrMalformed)
	}
	rawRODC := strings.TrimSpace(dsaRows[0].Text(attrMSDSIsRODC))
	switch {
	case strings.EqualFold(rawRODC, ldapBoolFalse):
		return ControllerRoleInfo{Host: wantHost, SettingsDN: settingsDN.String(), IsRODC: false}, nil
	case strings.EqualFold(rawRODC, ldapBoolTrue):
		return ControllerRoleInfo{Host: wantHost, SettingsDN: settingsDN.String(), IsRODC: true}, nil
	default:
		return ControllerRoleInfo{}, fmt.Errorf("verify controller role: %w: unreadable msDS-isRODC %q", ErrMalformed, rawRODC)
	}
}

func validateControllerRootDSE(rows []adldap.Entry, domainDN *adldap.DN, wantHost string) (*adldap.DN, error) {
	if len(rows) != 1 || rows[0].DN != "" {
		return nil, fmt.Errorf("verify controller role: %w: rootdse missing", ErrMalformed)
	}
	root := rows[0]
	defaultNC, err := adldap.ParseDN(strings.TrimSpace(root.Text("defaultNamingContext")))
	if err != nil || !domainDN.EqualFold(defaultNC) {
		return nil, fmt.Errorf("verify controller role: %w: defaultNamingContext mismatch", ErrMalformed)
	}
	gotHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(root.Text("dnsHostName")), "."))
	if gotHost != wantHost {
		return nil, fmt.Errorf("verify controller role: %w: dnsHostName %q does not match %q", ErrMalformed, gotHost, wantHost)
	}
	cfgDN, cfgErr := adldap.ParseDN(strings.TrimSpace(root.Text("configurationNamingContext")))
	settingsDN, setErr := adldap.ParseDN(strings.TrimSpace(root.Text(attrDSServiceName)))
	if cfgErr != nil || setErr != nil || !isNTDSSettingsDN(cfgDN, settingsDN) {
		return nil, fmt.Errorf("verify controller role: %w: invalid dsServiceName", ErrMalformed)
	}
	return settingsDN, nil
}

func isNTDSSettingsDN(cfgDN, settingsDN *adldap.DN) bool {
	cfgRDNs, setRDNs := cfgDN.RDNs(), settingsDN.RDNs()
	if len(cfgRDNs) == 0 || len(setRDNs) < 2 || !cfgDN.AncestorOf(settingsDN) {
		return false
	}
	first := setRDNs[0].Attributes
	return len(first) == 1 && strings.EqualFold(first[0].Type, rdnTypeCN) && strings.EqualFold(first[0].Value, rdnNTDSSettings)
}
