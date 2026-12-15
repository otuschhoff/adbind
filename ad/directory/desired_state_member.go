package directory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

const (
	// DesiredStateActionAdd indicates adding a member to a group.
	DesiredStateActionAdd = "add"
	// DesiredStateActionRemove indicates removing a member from a group.
	DesiredStateActionRemove = "remove"
)

// ErrGroupNotAllowed is returned when a resolved group GUID is outside an
// explicit allowlist in [PlanMemberDesiredState].
var ErrGroupNotAllowed = errors.New("directory: group is outside the configured allowlist")

// TypedSelector identifies a directory object by typed attribute ("guid", "dn",
// "account"/"sam", or user-only "upn").
type TypedSelector struct {
	Attribute string
	Value     string
}

// MemberDesiredStateSpec describes the desired direct group memberships for a
// single subject (user or nested group).
type MemberDesiredStateSpec struct {
	Subject TypedSelector
	Groups  []TypedSelector
}

// MemberDesiredStateAction is one planned direct-group add or remove for a
// subject.
type MemberDesiredStateAction struct {
	Action string
	Group  DirectGroupRef
}

// MemberDesiredStateEntry is the planned desired-state diff for one subject.
type MemberDesiredStateEntry struct {
	Subject DirectGroupRef
	Desired []DirectGroupRef
	Current int
	Adds    int
	Removes int
	Actions []MemberDesiredStateAction
	Planned bool
	Issue   string
}

// ResolveTypedSelector resolves a single [TypedSelector] under baseDN to its
// canonical GUID, DN, and sAMAccountName. Returns [ErrNotFound] when 0 objects
// match, [ErrAmbiguous] when multiple objects match, or [ErrMalformed] for
// invalid selectors or incomplete directory entries.
func ResolveTypedSelector(
	ctx context.Context,
	q Querier,
	baseDN string,
	kind ObjectKind,
	sel TypedSelector,
) (DirectGroupRef, error) {
	if ctx == nil || isNilInterface(q) {
		return DirectGroupRef{}, ErrMalformed
	}
	base, err := adldap.ParseDN(strings.TrimSpace(baseDN))
	if err != nil {
		return DirectGroupRef{}, ErrMalformed
	}
	attr := strings.ToLower(strings.TrimSpace(sel.Attribute))
	if attr == "sam" {
		attr = "account"
	}
	reqBase, clause, err := BuildSelectorFilter(kind, attr, strings.TrimSpace(sel.Value), base)
	if err != nil {
		return DirectGroupRef{}, err
	}
	classFilter := FilterGroups()
	if kind == ObjectKindUser {
		classFilter = FilterUsers()
	}
	filter := classFilter
	if clause != "" {
		filter = FilterAnd(classFilter, clause)
	}
	scope := adldap.ScopeWholeSubtree
	if attr == "dn" {
		scope = adldap.ScopeBaseObject
	}
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       reqBase,
		Scope:        scope,
		DerefAliases: adldap.NeverDerefAliases,
		Filter:       filter,
		Attributes:   []string{schema.AttrObjectGUID, schema.AttrSAMAccountName},
	})
	if err != nil {
		return DirectGroupRef{}, fmt.Errorf("query typed object selector: %w", err)
	}
	if len(rows) == 0 {
		return DirectGroupRef{}, ErrNotFound
	}
	if len(rows) > 1 {
		return DirectGroupRef{}, ErrAmbiguous
	}
	dn, dnErr := adldap.ParseDN(rows[0].DN)
	guid, guidOK := rows[0].GUID()
	account := rows[0].Text(schema.AttrSAMAccountName)
	if dnErr != nil || !base.EqualOrAncestorOf(dn) || !guidOK || account == "" {
		return DirectGroupRef{}, ErrMalformed
	}
	return DirectGroupRef{GUID: guid.String(), DN: dn.String(), Account: account}, nil
}

// PlanMemberDesiredState resolves each subject and its desired groups under
// baseDN, reads each subject's current direct groups via
// [ListDirectGroupsForMember], and computes the sorted GUID add/remove delta.
//
// Returns the per-subject entries and true when every subject planned cleanly
// without cancellation or resolution errors.
func PlanMemberDesiredState(
	ctx context.Context,
	q Querier,
	baseDN string,
	subjectKind ObjectKind,
	specs []MemberDesiredStateSpec,
	allowGroupGUIDs map[string]bool,
) ([]MemberDesiredStateEntry, bool) {
	if ctx == nil || isNilInterface(q) {
		return nil, false
	}
	if subjectKind == "" {
		subjectKind = ObjectKindUser
	}
	entries := make([]MemberDesiredStateEntry, 0, len(specs))
	allPlanned := true
	for _, spec := range specs {
		if ctx.Err() != nil {
			allPlanned = false
			break
		}
		entry := planOneMemberDesiredState(ctx, q, baseDN, subjectKind, spec, allowGroupGUIDs)
		if !entry.Planned {
			allPlanned = false
		}
		entries = append(entries, entry)
	}
	return entries, allPlanned
}

func planOneMemberDesiredState(
	ctx context.Context,
	q Querier,
	baseDN string,
	subjectKind ObjectKind,
	spec MemberDesiredStateSpec,
	allowGroupGUIDs map[string]bool,
) MemberDesiredStateEntry {
	subject, err := ResolveTypedSelector(ctx, q, baseDN, subjectKind, spec.Subject)
	if err != nil {
		return MemberDesiredStateEntry{
			Subject: DirectGroupRef{Account: spec.Subject.Value},
			Desired: []DirectGroupRef{},
			Actions: []MemberDesiredStateAction{},
			Issue:   err.Error(),
		}
	}
	desired, err := resolveDesiredGroupSelectors(ctx, q, baseDN, spec.Groups, allowGroupGUIDs)
	if err != nil {
		return MemberDesiredStateEntry{
			Subject: subject,
			Desired: []DirectGroupRef{},
			Actions: []MemberDesiredStateAction{},
			Issue:   err.Error(),
		}
	}
	current, err := ListDirectGroupsForMember(ctx, q, baseDN, subject.DN, allowGroupGUIDs)
	if err != nil {
		return MemberDesiredStateEntry{
			Subject: subject,
			Desired: desired,
			Actions: []MemberDesiredStateAction{},
			Issue:   err.Error(),
		}
	}
	actions, adds, removes := diffDirectGroupRefs(desired, current)
	return MemberDesiredStateEntry{
		Subject: subject,
		Desired: desired,
		Current: len(current),
		Adds:    adds,
		Removes: removes,
		Actions: actions,
		Planned: true,
	}
}

func resolveDesiredGroupSelectors(
	ctx context.Context,
	q Querier,
	baseDN string,
	selectors []TypedSelector,
	allowGroupGUIDs map[string]bool,
) ([]DirectGroupRef, error) {
	groups := make([]DirectGroupRef, 0, len(selectors))
	seen := make(map[string]bool, len(selectors))
	for _, sel := range selectors {
		g, err := ResolveTypedSelector(ctx, q, baseDN, ObjectKindGroup, sel)
		if err != nil {
			return nil, err
		}
		if allowGroupGUIDs != nil && !allowGroupGUIDs[strings.ToLower(g.GUID)] {
			return nil, ErrGroupNotAllowed
		}
		if !seen[g.GUID] {
			seen[g.GUID] = true
			groups = append(groups, g)
		}
	}
	slices.SortFunc(groups, func(a, b DirectGroupRef) int {
		return cmp.Compare(a.GUID, b.GUID)
	})
	return groups, nil
}

func diffDirectGroupRefs(desired, current []DirectGroupRef) ([]MemberDesiredStateAction, int, int) {
	actions := []MemberDesiredStateAction{}
	var adds, removes int
	for len(desired) != 0 || len(current) != 0 {
		switch {
		case len(current) == 0 || (len(desired) != 0 && desired[0].GUID < current[0].GUID):
			actions = append(actions, MemberDesiredStateAction{Action: DesiredStateActionAdd, Group: desired[0]})
			desired = desired[1:]
			adds++
		case len(desired) == 0 || current[0].GUID < desired[0].GUID:
			actions = append(actions, MemberDesiredStateAction{Action: DesiredStateActionRemove, Group: current[0]})
			current = current[1:]
			removes++
		default:
			desired, current = desired[1:], current[1:]
		}
	}
	return actions, adds, removes
}
