package directory

import (
	"context"
	"fmt"
	"slices"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

// AttrAction specifies how [PlanAttributeChanges] modifies an LDAP attribute.
type AttrAction string

const (
	// AttrSet replaces the attribute with Values (or deletes the attribute when
	// Values is empty).
	AttrSet AttrAction = "set"
	// AttrAdd adds values not already present in the current attribute value set.
	AttrAdd AttrAction = "add"
	// AttrRemove deletes specific values present in current (or deletes the
	// entire attribute when Values is empty).
	AttrRemove AttrAction = "remove"
)

// AttributeOp describes one desired attribute modification against an LDAP entry.
type AttributeOp struct {
	Action    AttrAction
	Attribute string
	Values    []string
}

// PlanAttributeChanges computes an idempotent LDAP [adldap.MutationChange]
// between current attribute values and op. It returns the resulting value set,
// the minimal mutation change, and changed == true only when a directory write
// is actually required (skipping no-op sets, adds, and removes).
func PlanAttributeChanges(current []string, op AttributeOp) ([]string, adldap.MutationChange, bool) {
	attr := strings.TrimSpace(op.Attribute)
	if attr == "" {
		return slices.Clone(current), adldap.MutationChange{}, false
	}
	switch op.Action {
	case AttrSet:
		return planAttrSet(current, attr, op.Values)
	case AttrAdd:
		return planAttrAdd(current, attr, op.Values)
	case AttrRemove:
		return planAttrRemove(current, attr, op.Values)
	default:
		return slices.Clone(current), adldap.MutationChange{}, false
	}
}

func planAttrSet(current []string, attr string, desired []string) ([]string, adldap.MutationChange, bool) {
	target := dedupStrings(desired)
	if len(target) == 0 {
		if len(current) == 0 {
			return nil, adldap.MutationChange{}, false
		}
		return nil, adldap.MutationChange{
			Operation: adldap.MutationDeleteValues,
			Attribute: adldap.Attribute{Name: attr},
		}, true
	}
	if stringSetsEqual(current, target) {
		return slices.Clone(current), adldap.MutationChange{}, false
	}
	return target, adldap.MutationChange{
		Operation: adldap.MutationReplaceValues,
		Attribute: adldap.Attribute{Name: attr, Values: stringsToByteSlices(target)},
	}, true
}

func planAttrAdd(current []string, attr string, add []string) ([]string, adldap.MutationChange, bool) {
	existing := stringSet(current)
	var toAdd []string
	for _, v := range dedupStrings(add) {
		if _, present := existing[v]; !present {
			toAdd = append(toAdd, v)
		}
	}
	if len(toAdd) == 0 {
		return slices.Clone(current), adldap.MutationChange{}, false
	}
	after := make([]string, 0, len(current)+len(toAdd))
	after = append(after, current...)
	after = append(after, toAdd...)
	return after, adldap.MutationChange{
		Operation: adldap.MutationAddValues,
		Attribute: adldap.Attribute{Name: attr, Values: stringsToByteSlices(toAdd)},
	}, true
}

func planAttrRemove(current []string, attr string, remove []string) ([]string, adldap.MutationChange, bool) {
	if len(current) == 0 {
		return nil, adldap.MutationChange{}, false
	}
	if len(remove) == 0 {
		return nil, adldap.MutationChange{
			Operation: adldap.MutationDeleteValues,
			Attribute: adldap.Attribute{Name: attr},
		}, true
	}
	existing := stringSet(current)
	var toRemove []string
	removeSet := make(map[string]struct{}, len(remove))
	for _, v := range dedupStrings(remove) {
		if _, present := existing[v]; present {
			toRemove = append(toRemove, v)
			removeSet[v] = struct{}{}
		}
	}
	if len(toRemove) == 0 {
		return slices.Clone(current), adldap.MutationChange{}, false
	}
	after := make([]string, 0, len(current)-len(toRemove))
	for _, v := range current {
		if _, dropped := removeSet[v]; !dropped {
			after = append(after, v)
		}
	}
	if len(after) == 0 {
		after = nil
	}
	return after, adldap.MutationChange{
		Operation: adldap.MutationDeleteValues,
		Attribute: adldap.Attribute{Name: attr, Values: stringsToByteSlices(toRemove)},
	}, true
}

// ApplyAttributeChanges applies changes to dn via a single atomic
// [adldap.MutationModify] request and verifies that the server reported
// [adldap.MutationApplied].
func ApplyAttributeChanges(
	ctx context.Context,
	mutator Mutator,
	dn string,
	changes []adldap.MutationChange,
) (adldap.MutationResult, error) {
	if ctx == nil || mutator == nil {
		return adldap.MutationResult{}, fmt.Errorf("apply attribute changes: %w: context and mutator required", ErrMalformed)
	}
	dn = strings.TrimSpace(dn)
	if err := validateDirectoryDN(dn); err != nil {
		return adldap.MutationResult{}, fmt.Errorf("apply attribute changes dn: %w", err)
	}
	if len(changes) == 0 {
		return adldap.MutationResult{}, fmt.Errorf("apply attribute changes: %w: at least one change required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return adldap.MutationResult{}, fmt.Errorf("start apply attribute changes: %w", err)
	}

	req := adldap.MutationRequest{
		Operation: adldap.MutationModify,
		DN:        dn,
		Changes:   slices.Clone(changes),
	}
	res, err := mutator.Mutate(ctx, req)
	if err != nil {
		return res, fmt.Errorf("apply attribute changes on %q: %w", dn, err)
	}
	if res.Outcome != adldap.MutationApplied {
		return res, fmt.Errorf("apply attribute changes on %q: unexpected outcome %q (code %d)", dn, res.Outcome, res.ResultCode)
	}
	return res, nil
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func stringSet(in []string) map[string]struct{} {
	m := make(map[string]struct{}, len(in))
	for _, v := range in {
		m[v] = struct{}{}
	}
	return m
}

func stringSetsEqual(a, b []string) bool {
	sa := stringSet(a)
	sb := stringSet(b)
	if len(sa) != len(sb) {
		return false
	}
	for k := range sa {
		if _, ok := sb[k]; !ok {
			return false
		}
	}
	return true
}

func stringsToByteSlices(in []string) [][]byte {
	out := make([][]byte, len(in))
	for i, v := range in {
		out[i] = []byte(v)
	}
	return out
}
