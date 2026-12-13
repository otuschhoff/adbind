package directory

import (
	"context"
	"fmt"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

const maxMemberModifyChanges = 2

// MemberChangePlan describes the idempotent diff between a group's current
// direct member DNs and a requested set of additions and removals.
type MemberChangePlan struct {
	Added     []string
	Removed   []string
	Unchanged []string
	Changes   []adldap.MutationChange
}

// PlanMemberChanges computes an idempotent LDAP Modify plan for a group's
// direct "member" attribute given currentDNs, addDNs, and removeDNs.
// All DNs are validated and compared by canonical RFC 4514 lowercase form;
// overlapping add/remove DNs return [ErrMalformed].
//
//nolint:revive // DNs is the plural of DN (Distinguished Name), not DNS.
func PlanMemberChanges(currentDNs, addDNs, removeDNs []string) (MemberChangePlan, error) {
	current := make(map[string]struct{}, len(currentDNs))
	for _, raw := range currentDNs {
		key, err := canonicalDNKey(strings.TrimSpace(raw))
		if err != nil {
			return MemberChangePlan{}, fmt.Errorf("plan member changes current dn: %w", err)
		}
		current[key] = struct{}{}
	}
	adds, addKeys, err := normalizeMemberEntries("add", addDNs)
	if err != nil {
		return MemberChangePlan{}, err
	}
	removes, removeKeys, err := normalizeMemberEntries("remove", removeDNs)
	if err != nil {
		return MemberChangePlan{}, err
	}
	for key := range addKeys {
		if _, conflict := removeKeys[key]; conflict {
			return MemberChangePlan{}, fmt.Errorf("plan member changes: %w: member DN appears in both add and remove lists", ErrMalformed)
		}
	}
	return buildMemberChangePlan(current, adds, removes), nil
}

type normalizedMemberDN struct {
	raw []byte
	key string
}

func buildMemberChangePlan(current map[string]struct{}, adds, removes []normalizedMemberDN) MemberChangePlan {
	var plan MemberChangePlan
	var addValues, removeValues [][]byte
	for _, entry := range adds {
		dn := string(entry.raw)
		if _, exists := current[entry.key]; exists {
			plan.Unchanged = append(plan.Unchanged, dn)
			continue
		}
		plan.Added = append(plan.Added, dn)
		addValues = append(addValues, entry.raw)
	}
	for _, entry := range removes {
		dn := string(entry.raw)
		if _, exists := current[entry.key]; !exists {
			plan.Unchanged = append(plan.Unchanged, dn)
			continue
		}
		plan.Removed = append(plan.Removed, dn)
		removeValues = append(removeValues, entry.raw)
	}
	if len(addValues) > 0 {
		plan.Changes = append(plan.Changes, adldap.MutationChange{
			Operation: adldap.MutationAddValues,
			Attribute: adldap.Attribute{Name: schema.AttrMember, Values: addValues},
		})
	}
	if len(removeValues) > 0 {
		plan.Changes = append(plan.Changes, adldap.MutationChange{
			Operation: adldap.MutationDeleteValues,
			Attribute: adldap.Attribute{Name: schema.AttrMember, Values: removeValues},
		})
	}
	return plan
}

// ModifyGroupMembers applies an atomic LDAP Modify on groupDN's member
// attribute using [adldap.MutationAddValues] and/or
// [adldap.MutationDeleteValues] (never replacing the entire member list).
// It validates all DNs, rejects empty no-op calls and overlapping add/remove
// DNs (using parsed RFC 4514 canonicalization), and deduplicates values within
// each slice.
func ModifyGroupMembers(
	ctx context.Context,
	mutator Mutator,
	groupDN string,
	addMembers, removeMembers []string,
) (adldap.MutationResult, error) {
	if ctx == nil || mutator == nil {
		return adldap.MutationResult{}, fmt.Errorf("modify group members: %w: context and mutator required", ErrMalformed)
	}
	groupDN = strings.TrimSpace(groupDN)
	if err := validateDirectoryDN(groupDN); err != nil {
		return adldap.MutationResult{}, fmt.Errorf("modify group members group dn: %w", err)
	}
	if len(addMembers) == 0 && len(removeMembers) == 0 {
		return adldap.MutationResult{}, fmt.Errorf("modify group members: %w: at least one add or remove member DN required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return adldap.MutationResult{}, fmt.Errorf("start modify group members: %w", err)
	}

	adds, addKeys, err := normalizeMemberList("add", addMembers)
	if err != nil {
		return adldap.MutationResult{}, err
	}
	removes, removeKeys, err := normalizeMemberList("remove", removeMembers)
	if err != nil {
		return adldap.MutationResult{}, err
	}
	for key := range addKeys {
		if _, conflict := removeKeys[key]; conflict {
			return adldap.MutationResult{}, fmt.Errorf("modify group members: %w: member DN appears in both add and remove lists", ErrMalformed)
		}
	}

	changes := make([]adldap.MutationChange, 0, maxMemberModifyChanges)
	if len(adds) > 0 {
		changes = append(changes, adldap.MutationChange{
			Operation: adldap.MutationAddValues,
			Attribute: adldap.Attribute{Name: schema.AttrMember, Values: adds},
		})
	}
	if len(removes) > 0 {
		changes = append(changes, adldap.MutationChange{
			Operation: adldap.MutationDeleteValues,
			Attribute: adldap.Attribute{Name: schema.AttrMember, Values: removes},
		})
	}

	req := adldap.MutationRequest{
		Operation: adldap.MutationModify,
		DN:        groupDN,
		Changes:   changes,
	}
	res, err := mutator.Mutate(ctx, req)
	if err != nil {
		return adldap.MutationResult{}, fmt.Errorf("modify group members on %q: %w", groupDN, err)
	}
	return res, nil
}

func normalizeMemberEntries(kind string, raw []string) ([]normalizedMemberDN, map[string]struct{}, error) {
	if len(raw) == 0 {
		return nil, nil, nil
	}
	entries := make([]normalizedMemberDN, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, dn := range raw {
		trimmed := strings.TrimSpace(dn)
		if err := validateDirectoryDN(trimmed); err != nil {
			return nil, nil, fmt.Errorf("modify group members %s dn: %w", kind, err)
		}
		key, err := canonicalDNKey(trimmed)
		if err != nil {
			return nil, nil, fmt.Errorf("modify group members %s dn: %w", kind, err)
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		entries = append(entries, normalizedMemberDN{raw: []byte(trimmed), key: key})
	}
	return entries, seen, nil
}

func normalizeMemberList(kind string, raw []string) ([][]byte, map[string]struct{}, error) {
	entries, seen, err := normalizeMemberEntries(kind, raw)
	if err != nil || len(entries) == 0 {
		return nil, seen, err
	}
	values := make([][]byte, len(entries))
	for i, e := range entries {
		values[i] = e.raw
	}
	return values, seen, nil
}

func canonicalDNKey(dn string) (string, error) {
	parsed, err := adldap.ParseDN(dn)
	if err != nil {
		return "", fmt.Errorf("parse dn: %w", err)
	}
	return strings.ToLower(adldap.FormatRDNs(parsed.RDNs())), nil
}

// ReadDirectMembers reads all direct member DNs of groupDN using a base-object
// lookup followed by [ReadRangedValues] with objectGUID drift verification.
func ReadDirectMembers(
	ctx context.Context,
	q Querier,
	groupDN string,
	opts RangedOptions,
) ([]string, error) {
	if ctx == nil || q == nil {
		return nil, fmt.Errorf("read direct members: %w: context and querier required", ErrMalformed)
	}
	groupDN = strings.TrimSpace(groupDN)
	if err := validateDirectoryDN(groupDN); err != nil {
		return nil, fmt.Errorf("read direct members group dn: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start read direct members: %w", err)
	}
	return readBaseRangedAttr(ctx, q, querierSearcher{querier: q}, groupDN, schema.AttrMember, opts, false)
}

func readBaseRangedAttr(
	ctx context.Context,
	q Querier,
	searcher Searcher,
	dn, attr string,
	opts RangedOptions,
	ignoreMissing bool,
) ([]string, error) {
	req := adldap.SearchRequest{
		BaseDN:       dn,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       filterAllObjects,
		Attributes:   []string{schema.AttrObjectGUID, attr},
	}
	entries, err := q.Query(ctx, req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("query %s on %q: %w", attr, dn, ctxErr)
		}
		if ignoreMissing && adldap.IsResultCode(err, adldap.ResultNoSuchObject) {
			return nil, nil
		}
		return nil, fmt.Errorf("query %s on %q: %w", attr, dn, err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("finish %s query on %q: %w", attr, dn, ctxErr)
	}
	if len(entries) == 0 {
		if ignoreMissing {
			return nil, nil
		}
		return nil, ErrNotFound
	}
	if len(entries) != 1 {
		return nil, fmt.Errorf("read %s on %q expected 1 entry, got %d: %w", attr, dn, len(entries), ErrMalformed)
	}
	return ReadRangedValues(ctx, searcher, &entries[0], attr, opts)
}
