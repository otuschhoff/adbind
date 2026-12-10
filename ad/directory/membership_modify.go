package directory

import (
	"context"
	"fmt"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

// ModifyGroupMembers applies an atomic LDAP Modify on groupDN's member
// attribute using [adldap.MutationAddValues] and/or
// [adldap.MutationDeleteValues] (never replacing the entire member list).
// It validates all DNs, rejects empty no-op calls and overlapping add/remove
// DNs, and deduplicates values within each slice.
func ModifyGroupMembers(
	ctx context.Context,
	mutator Mutator,
	groupDN string,
	addMembers, removeMembers []string,
) (adldap.MutationResult, error) {
	if ctx == nil || mutator == nil {
		return adldap.MutationResult{}, fmt.Errorf("modify group members: %w: context and mutator required", ErrMalformed)
	}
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

	changes := make([]adldap.MutationChange, 0, 2)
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

func normalizeMemberList(kind string, raw []string) ([][]byte, map[string]struct{}, error) {
	if len(raw) == 0 {
		return nil, nil, nil
	}
	values := make([][]byte, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, dn := range raw {
		trimmed := strings.TrimSpace(dn)
		if err := validateDirectoryDN(trimmed); err != nil {
			return nil, nil, fmt.Errorf("modify group members %s dn: %w", kind, err)
		}
		key := strings.ToLower(trimmed)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		values = append(values, []byte(trimmed))
	}
	return values, seen, nil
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
	if err := validateDirectoryDN(groupDN); err != nil {
		return nil, fmt.Errorf("read direct members group dn: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start read direct members: %w", err)
	}

	req := adldap.SearchRequest{
		BaseDN:       groupDN,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       "(objectClass=*)",
		Attributes:   []string{schema.AttrObjectGUID, schema.AttrMember},
	}
	entries, err := q.Query(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("query direct members of %q: %w", groupDN, err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("finish direct members query for %q: %w", groupDN, ctxErr)
	}
	if len(entries) == 0 {
		return nil, ErrNotFound
	}
	if len(entries) != 1 {
		return nil, fmt.Errorf("read direct members expected 1 entry, got %d: %w", len(entries), ErrMalformed)
	}
	return ReadRangedValues(ctx, querierSearcher{querier: q}, &entries[0], schema.AttrMember, opts)
}
