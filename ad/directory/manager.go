package directory

import (
	"context"
	"fmt"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
	"github.com/otuschhoff/adbind/ad/syntax"
)

const (
	attrDisplayName = "displayName"
	attrCN          = "cn"
	attrUIDNumber   = "uidNumber"
	attrGIDNumber   = "gidNumber"
)

// ManagerInfo describes a resolved same-domain managedBy principal (user or
// group).
type ManagerInfo struct {
	Kind        PrincipalKind
	DN          string
	GUID        secdesc.GUID
	Account     string
	DisplayName string
}

// ResolveManager resolves a same-domain managedBy DN to its principal kind,
// GUID, sAMAccountName, and displayName.
func ResolveManager(ctx context.Context, q Querier, domainBase, managerDN string) (ManagerInfo, error) {
	if ctx == nil || isNilInterface(q) {
		return ManagerInfo{}, ErrMalformed
	}
	baseDN, err := adldap.ParseDN(strings.TrimSpace(domainBase))
	if err != nil {
		return ManagerInfo{}, ErrMalformed
	}
	targetDN, err := adldap.ParseDN(strings.TrimSpace(managerDN))
	if err != nil || !targetDN.InSameDomain(baseDN) {
		return ManagerInfo{}, ErrMalformed
	}
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       targetDN.String(),
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       FilterOr(FilterGroups(), FilterUsers()),
		Attributes:   []string{"objectClass", schema.AttrObjectGUID, attrDisplayName, schema.AttrSAMAccountName},
	})
	if err != nil {
		return ManagerInfo{}, fmt.Errorf("query manager %q: %w", targetDN.String(), err)
	}
	if len(rows) != 1 || !equalCanonicalDN(targetDN.String(), rows[0].DN) {
		return ManagerInfo{}, ErrMalformed
	}
	kind := ClassifyObjectClass(&rows[0])
	if kind != PrincipalGroup && kind != PrincipalUser {
		return ManagerInfo{}, ErrMalformed
	}
	guid, _ := rows[0].GUID()
	return ManagerInfo{
		Kind:        kind,
		DN:          rows[0].DN,
		GUID:        guid,
		Account:     rows[0].Text(schema.AttrSAMAccountName),
		DisplayName: rows[0].Text(attrDisplayName),
	}, nil
}

// MemberDetail describes a resolved direct group member entry.
type MemberDetail struct {
	DN          string
	Kind        PrincipalKind
	SID         string
	Account     string
	DisplayName string
	Description string
	Enabled     *bool
	HasPOSIX    bool
}

// ResolveMemberDetails partitions members into local, foreign, and invalid
// entries, resolves local DNs in batches, and decodes common member fields
// (type, SID, account, displayName, description, enabled state, and POSIX
// uidNumber/gidNumber presence) preserving input order.
func ResolveMemberDetails(
	ctx context.Context,
	q Querier,
	domainBase string,
	members []string,
) ([]MemberDetail, bool, error) {
	if len(members) == 0 {
		return nil, true, nil
	}
	if ctx == nil || isNilInterface(q) {
		return nil, false, ErrMalformed
	}
	baseDN, parseErr := adldap.ParseDN(strings.TrimSpace(domainBase))
	if parseErr != nil {
		return nil, false, ErrMalformed
	}
	local, foreign, invalid := PartitionDNsByDomain(baseDN, members)
	resolved := seedForeignMemberDetails(foreign, len(members))
	complete := len(invalid) == 0

	entries, resolveErr := ResolveDNs(
		ctx, q, baseDN.String(), local,
		[]string{
			"objectClass", schema.AttrObjectSID, schema.AttrSAMAccountName,
			attrDisplayName, attrDescription, attrCN,
			schema.AttrUserAccountControl, attrUIDNumber, attrGIDNumber,
		},
	)
	if resolveErr != nil {
		complete = false
	}
	for _, row := range entries {
		dn, dnErr := adldap.ParseDN(row.DN)
		if dnErr != nil {
			continue
		}
		resolved[strings.ToLower(dn.String())] = decodeMemberDetail(row, dn.String())
	}

	details, allFound := collectOrderedMemberDetails(members, resolved)
	return details, complete && allFound, resolveErr
}

func seedForeignMemberDetails(foreign []string, capacity int) map[string]MemberDetail {
	resolved := make(map[string]MemberDetail, capacity)
	for _, rawDN := range foreign {
		if dn, dnErr := adldap.ParseDN(rawDN); dnErr == nil {
			resolved[strings.ToLower(dn.String())] = MemberDetail{DN: rawDN, Kind: PrincipalForeign}
		}
	}
	return resolved
}

func collectOrderedMemberDetails(members []string, resolved map[string]MemberDetail) ([]MemberDetail, bool) {
	details := make([]MemberDetail, 0, len(members))
	allFound := true
	for _, rawDN := range members {
		if dn, dnErr := adldap.ParseDN(rawDN); dnErr == nil {
			if detail, ok := resolved[strings.ToLower(dn.String())]; ok {
				details = append(details, detail)
				continue
			}
		}
		allFound = false
		details = append(details, MemberDetail{DN: rawDN, Kind: PrincipalOther})
	}
	return details, allFound
}

func decodeMemberDetail(row *adldap.Entry, dn string) MemberDetail {
	kind := ClassifyObjectClass(row)
	display := row.Text(attrDisplayName)
	desc := row.Text(attrDescription)
	if display == "" && desc == "" {
		display = row.Text(attrCN)
	}
	var enabled *bool
	if kind == PrincipalUser || kind == PrincipalComputer {
		enabled = entryAccountEnabled(row)
	}
	sidStr := ""
	if sid, ok := row.SID(); ok {
		sidStr = sid.String()
	}
	return MemberDetail{
		DN:          dn,
		Kind:        kind,
		SID:         sidStr,
		Account:     row.Text(schema.AttrSAMAccountName),
		DisplayName: display,
		Description: desc,
		Enabled:     enabled,
		HasPOSIX:    row.Text(attrUIDNumber) != "" && row.Text(attrGIDNumber) != "",
	}
}

func entryAccountEnabled(row *adldap.Entry) *bool {
	raw := row.Text(schema.AttrUserAccountControl)
	if raw == "" {
		return nil
	}
	uac, err := syntax.ParseUserAccountControl(raw)
	if err != nil {
		return nil
	}
	v := uac.Enabled()
	return &v
}
