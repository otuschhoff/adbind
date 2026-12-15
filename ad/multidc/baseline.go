package multidc

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

const (
	// maxBaselineLinkBytes caps a single returned member DN string to guard
	// against malformed or oversized LDAP attribute values.
	maxBaselineLinkBytes = 1024
	// minBinarySIDBytes is the minimum wire length of an AD binary SID with at
	// least one 32-bit sub-authority (8-byte header + 4-byte sub-authority).
	minBinarySIDBytes = 12

	attrSAMAccountType = "sAMAccountType"
	attrAdminCount     = "adminCount"
	attrCriticalSystem = "isCriticalSystemObject"
)

// DesiredStateBaselineOptions configures [ReadDesiredStateBaseline].
type DesiredStateBaselineOptions struct {
	// DomainBaseDN is the domain naming context DN (e.g. "DC=example,DC=test").
	DomainBaseDN string
	// GroupBaseDN is the base DN under which the target group must reside.
	// Defaults to DomainBaseDN when empty.
	GroupBaseDN string
	// LocalSID is the canonical domain SID string (e.g. "S-1-5-21-...").
	LocalSID string
	// MaxLinks caps the total number of direct member links read from the group.
	MaxLinks int
}

// ReadDesiredStateBaseline reads the USN-pinned direct member list of group on
// a single controller, classifies every link as either a managed user/local
// nested group or a preserved non-user object, re-reads the member list against
// the same uSNChanged to catch target renames during classification, and
// returns the GUID-sorted [DesiredStateBaseline].
func ReadDesiredStateBaseline(
	ctx context.Context,
	q directory.Querier,
	group Identity,
	opts DesiredStateBaselineOptions,
) (DesiredStateBaseline, error) {
	domainBase, groupBase, groupFilter, err := parseDesiredStateBaselineConfig(group, opts)
	if err != nil {
		return DesiredStateBaseline{}, err
	}
	readLinks := func(expectedUSN string) ([]string, string, error) {
		return ReadVersionedMembersWithOptions(ctx, q, group.DN, opts.MaxLinks, expectedUSN, VersionedMemberOptions{
			Filter: groupFilter,
			Attributes: []string{
				schema.AttrObjectGUID, schema.AttrObjectSID, schema.AttrObjectClass,
				schema.AttrSAMAccountName, attrSAMAccountType, attrAdminCount,
				attrCriticalSystem, attrUSNChanged,
			},
			RequireNonEmpty: true,
			VerifyRow: func(entry *adldap.Entry) error {
				if !verifyDesiredStateGroup(entry, groupBase, opts.LocalSID, group) {
					return directory.ErrMalformed
				}
				return nil
			},
		})
	}

	links, version, err := readLinks("")
	if err != nil {
		return DesiredStateBaseline{}, err
	}
	baseline, err := classifyDesiredStateLinks(ctx, q, domainBase, opts.LocalSID, group, links)
	if err != nil {
		return DesiredStateBaseline{}, err
	}
	// A target rename can change a returned link DN without editing the group.
	// Require both the link values and the group's USN to agree after lookup.
	confirmed, _, err := readLinks(version)
	if err != nil {
		return DesiredStateBaseline{}, err
	}
	if !slices.Equal(links, confirmed) {
		return DesiredStateBaseline{}, ErrUSNChanged
	}
	slices.SortFunc(baseline.Users, func(a, b Identity) int {
		return strings.Compare(a.GUID, b.GUID)
	})
	return baseline, nil
}

func parseDesiredStateBaselineConfig(
	group Identity,
	opts DesiredStateBaselineOptions,
) (*adldap.DN, *adldap.DN, string, error) {
	domainBase, err := adldap.ParseDN(opts.DomainBaseDN)
	if err != nil {
		return nil, nil, "", fmt.Errorf("parse domain base DN: %w: %w", directory.ErrMalformed, err)
	}
	groupBase := domainBase
	if opts.GroupBaseDN != "" {
		groupBase, err = adldap.ParseDN(opts.GroupBaseDN)
		if err != nil {
			return nil, nil, "", fmt.Errorf("parse group base DN: %w: %w", directory.ErrMalformed, err)
		}
	}
	parsedGUID, err := secdesc.ParseGUID(group.GUID)
	if err != nil || parsedGUID == (secdesc.GUID{}) {
		return nil, nil, "", fmt.Errorf("invalid group GUID: %w", directory.ErrMalformed)
	}
	return domainBase, groupBase, directory.FilterAnd(directory.FilterGroups(), directory.FilterObjectGUID(parsedGUID)), nil
}

func classifyDesiredStateLinks(
	ctx context.Context,
	q directory.Querier,
	domainBase *adldap.DN,
	localSID string,
	group Identity,
	links []string,
) (DesiredStateBaseline, error) {
	baseline := DesiredStateBaseline{
		Group: group,
		Users: []Identity{},
	}
	seen := map[string]bool{group.GUID: true}
	for _, link := range links {
		id, managed, classifyErr := classifyBaselineLink(ctx, q, domainBase, localSID, link)
		if classifyErr != nil {
			return DesiredStateBaseline{}, classifyErr
		}
		if seen[id.GUID] {
			return DesiredStateBaseline{}, fmt.Errorf("duplicate member GUID in baseline: %w", directory.ErrMalformed)
		}
		seen[id.GUID] = true
		if managed {
			baseline.Users = append(baseline.Users, id)
		} else {
			baseline.OtherCount++
		}
	}
	return baseline, nil
}

func verifyDesiredStateGroup(entry *adldap.Entry, groupBase *adldap.DN, localSID string, expected Identity) bool {
	id, ok := directory.ParseSameDomainIdentity(entry, groupBase, localSID)
	if !ok || id.GUID != expected.GUID || !adldap.EqualDN(id.DN, expected.DN) || !strings.EqualFold(id.Account, expected.Account) ||
		!directory.HasExactObjectClass(entry, "group") || !directory.IsOrdinaryGroup(entry, id.RID) {
		return false
	}
	usn := strings.TrimSpace(entry.Text(attrUSNChanged))
	val, err := strconv.ParseUint(usn, 10, 64)
	return err == nil && val != 0
}

func classifyBaselineLink(
	ctx context.Context,
	q directory.Querier,
	domainBase *adldap.DN,
	localSID, link string,
) (Identity, bool, error) {
	if len(link) == 0 || len(link) > maxBaselineLinkBytes || !utf8.ValidString(link) || strings.ContainsRune(link, 0) {
		return Identity{}, false, directory.ErrMalformed
	}
	dn, err := adldap.ParseDN(link)
	if err != nil || !domainBase.AncestorOf(dn) {
		return Identity{}, false, directory.ErrMalformed
	}
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       link,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		Filter:       "(objectClass=*)",
		Attributes: []string{
			schema.AttrObjectGUID, schema.AttrObjectSID, schema.AttrObjectClass,
			schema.AttrSAMAccountName, attrSAMAccountType,
		},
	})
	if err != nil {
		return Identity{}, false, fmt.Errorf("query baseline member link %q: %w", link, err)
	}
	if len(rows) == 1 && adldap.EqualDN(rows[0].DN, dn.String()) {
		if id, managed, known := ClassifyDesiredStateLink(&rows[0], domainBase, localSID); known {
			return id, managed, nil
		}
	}
	return Identity{}, false, directory.ErrMalformed
}

// ClassifyDesiredStateLink classifies a direct group member entry as either a
// managed desired-state subject (same-domain normal user or local nested group,
// managed=true, known=true), a preserved non-user object (computer, contact,
// FSP, etc., managed=false, known=true), or an unrecognized/malformed object
// (known=false).
func ClassifyDesiredStateLink(entry *adldap.Entry, domainBase *adldap.DN, localSID string) (Identity, bool, bool) {
	if entry == nil {
		return Identity{}, false, false
	}
	guid, guidOK := entry.GUID()
	sidRaw, sidOK := optionalScalarBytes(entry, schema.AttrObjectSID)
	typeRaw, typeOK := optionalScalarBytes(entry, attrSAMAccountType)
	if !guidOK || !sidOK || !typeOK {
		return Identity{}, false, false
	}
	var sidStr string
	if len(sidRaw) >= minBinarySIDBytes {
		if sid, consumed, err := secdesc.DecodeSID(sidRaw); err == nil && consumed == len(sidRaw) {
			sidStr = sid.String()
		}
	}
	accountType := string(typeRaw)
	_, local := directory.ParseSameDomainIdentity(entry, domainBase, localSID)
	id := Identity{
		GUID:    guid.String(),
		DN:      entry.DN,
		Account: entry.Text(schema.AttrSAMAccountName),
	}
	if directory.IsNormalUser(entry) || (local && directory.HasExactObjectClass(entry, "group") && directory.IsLocalMemberGroupType(accountType)) {
		return id, true, local
	}
	return id, false, directory.IsPreservedDesiredStateObject(entry, sidRaw, sidStr, accountType, local)
}

func optionalScalarBytes(entry *adldap.Entry, attr string) ([]byte, bool) {
	var value []byte
	for _, a := range entry.Attributes {
		switch {
		case strings.EqualFold(a.Name, attr):
			if value != nil || len(a.Values) != 1 || len(a.Values[0]) == 0 {
				return nil, false
			}
			value = a.Values[0]
		case len(a.Name) > len(attr) && a.Name[len(attr)] == ';' && strings.EqualFold(a.Name[:len(attr)], attr):
			return nil, false
		}
	}
	return value, true
}
