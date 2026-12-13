package directory

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

const (
	posixStatusAdd       = "add"
	posixStatusReplace   = "replace"
	posixStatusDelete    = "delete"
	posixStatusPlanned   = "planned"
	posixStatusUnchanged = "unchanged"
	posixStatusPreserved = "preserved"

	attrObjectClassName = "objectClass"
	attrUID             = "uid"
)

// POSIXUser holds the current Active Directory RFC 2307 POSIX attributes of a
// matched user account.
type POSIXUser struct {
	Account       string
	Name          string
	DisplayName   string
	UPN           string
	DN            string
	GUID          string
	ObjectClasses []string
	UIDNumber     string
	GIDNumber     string
	HomeDirectory string
	LoginShell    string
	GECOS         string
	UID           string
}

// POSIXGroup holds the current Active Directory RFC 2307 POSIX attributes of a
// matched group.
type POSIXGroup struct {
	Account   string
	Name      string
	DN        string
	GUID      string
	GIDNumber string
}

// POSIXUserPolicy defines organization-specific defaults and schema choices for
// RFC 2307 POSIX user enablement/disablement.
type POSIXUserPolicy struct {
	MinUID                int
	DefaultGID            int
	HomeDirPrefix         string
	HomeAttr              string // Defaults to "unixHomeDirectory" when empty.
	DefaultShell          string
	RequiredObjectClasses []string
	ManageUIDAttr         bool
}

func (p POSIXUserPolicy) homeAttribute() string {
	if p.HomeAttr != "" {
		return p.HomeAttr
	}
	return attrUnixHomeDirectory
}

// POSIXUserEnableOptions holds caller-supplied overrides for
// [PlanPOSIXUserEnable].
type POSIXUserEnableOptions struct {
	GIDNumber     int
	GIDExplicit   bool
	HomeDir       string
	LoginShell    string
	ShellExplicit bool
	GECOS         string
	UID           string
	DryRun        bool
}

// POSIXUserDisableOptions configures [PlanPOSIXUserDisable].
type POSIXUserDisableOptions struct {
	ForceUnsetUID bool
	DryRun        bool
}

// POSIXAttrChange records the before/after state of one LDAP attribute in a
// [POSIXPlan].
type POSIXAttrChange struct {
	Attribute string
	Before    string
	After     string
	Status    string
}

// POSIXPlan is the pure, inspectable LDAP modification plan returned by
// [PlanPOSIXUserEnable], [PlanPOSIXUserDisable], [PlanPOSIXGroupEnable], and
// [PlanPOSIXGroupDisable].
type POSIXPlan struct {
	DN           string
	AddClasses   []string
	ReplaceAttrs map[string]string
	DeleteAttrs  []string
	Changes      []POSIXAttrChange
	HasWrites    bool
}

// PlanPOSIXUserEnable computes the atomic attribute and objectClass changes
// required to POSIX-enable user with the allocated targetUID.
func PlanPOSIXUserEnable(
	user POSIXUser,
	policy POSIXUserPolicy,
	opts POSIXUserEnableOptions,
	targetUID string,
) POSIXPlan {
	plan := POSIXPlan{
		DN:           user.DN,
		ReplaceAttrs: map[string]string{},
	}
	plan.AddClasses = missingPOSIXObjectClasses(user.ObjectClasses, policy.RequiredObjectClasses)
	ocBefore := strings.Join(user.ObjectClasses, ", ")
	ocAfter := ocBefore
	ocStatus := posixStatusUnchanged
	if len(plan.AddClasses) > 0 {
		combined := append(slices.Clone(user.ObjectClasses), plan.AddClasses...)
		ocAfter = strings.Join(combined, ", ")
		ocStatus = posixChangeStatus(posixStatusAdd, opts.DryRun)
	}
	plan.Changes = append(plan.Changes, POSIXAttrChange{
		Attribute: attrObjectClassName,
		Before:    ocBefore,
		After:     ocAfter,
		Status:    ocStatus,
	})

	lowerAccount := strings.ToLower(user.Account)
	targetGID := resolvePOSIXTarget(user.GIDNumber, strconv.Itoa(opts.GIDNumber), opts.GIDExplicit, strconv.Itoa(policy.DefaultGID))
	targetHome := resolvePOSIXTarget(user.HomeDirectory, opts.HomeDir, opts.HomeDir != "", policy.HomeDirPrefix+lowerAccount)
	targetShell := resolvePOSIXTarget(user.LoginShell, opts.LoginShell, opts.ShellExplicit, policy.DefaultShell)
	targetGECOS := resolvePOSIXTarget(user.GECOS, opts.GECOS, opts.GECOS != "", user.DisplayName)

	specs := []posixAttrSpec{
		{name: schema.AttrUIDNumber, before: user.UIDNumber, after: targetUID},
		{name: schema.AttrGIDNumber, before: user.GIDNumber, after: targetGID},
		{name: policy.homeAttribute(), before: user.HomeDirectory, after: targetHome},
		{name: attrLoginShell, before: user.LoginShell, after: targetShell},
		{name: attrGECOS, before: user.GECOS, after: targetGECOS, optional: true},
	}
	if policy.ManageUIDAttr {
		targetUnixUID := resolvePOSIXTarget(user.UID, opts.UID, opts.UID != "", lowerAccount)
		specs = append(specs, posixAttrSpec{name: attrUID, before: user.UID, after: targetUnixUID})
	}

	for _, spec := range specs {
		if spec.optional && spec.before == "" && spec.after == "" {
			continue
		}
		status := posixStatusUnchanged
		if spec.before != spec.after {
			plan.ReplaceAttrs[spec.name] = spec.after
			op := posixStatusReplace
			if spec.before == "" {
				op = posixStatusAdd
			}
			status = posixChangeStatus(op, opts.DryRun)
		}
		plan.Changes = append(plan.Changes, POSIXAttrChange{
			Attribute: spec.name,
			Before:    spec.before,
			After:     spec.after,
			Status:    status,
		})
	}
	plan.HasWrites = len(plan.AddClasses) > 0 || len(plan.ReplaceAttrs) > 0
	return plan
}

type posixAttrSpec struct {
	name     string
	before   string
	after    string
	optional bool
}

// PlanPOSIXUserDisable computes the attribute deletions required to disable
// POSIX attributes on user. By default uidNumber is preserved unless
// opts.ForceUnsetUID is true.
func PlanPOSIXUserDisable(
	user POSIXUser,
	policy POSIXUserPolicy,
	opts POSIXUserDisableOptions,
) POSIXPlan {
	plan := POSIXPlan{DN: user.DN}
	if user.UIDNumber != "" {
		if opts.ForceUnsetUID {
			plan.DeleteAttrs = append(plan.DeleteAttrs, schema.AttrUIDNumber)
			plan.Changes = append(plan.Changes, POSIXAttrChange{
				Attribute: schema.AttrUIDNumber,
				Before:    user.UIDNumber,
				Status:    posixChangeStatus(posixStatusDelete, opts.DryRun),
			})
		} else {
			plan.Changes = append(plan.Changes, POSIXAttrChange{
				Attribute: schema.AttrUIDNumber,
				Before:    user.UIDNumber,
				After:     user.UIDNumber,
				Status:    posixStatusPreserved,
			})
		}
	}
	attrs := []struct{ name, current string }{
		{schema.AttrGIDNumber, user.GIDNumber},
		{policy.homeAttribute(), user.HomeDirectory},
		{attrLoginShell, user.LoginShell},
		{attrGECOS, user.GECOS},
	}
	if policy.ManageUIDAttr {
		attrs = append(attrs, struct{ name, current string }{attrUID, user.UID})
	}
	for _, spec := range attrs {
		if spec.current == "" {
			continue
		}
		plan.DeleteAttrs = append(plan.DeleteAttrs, spec.name)
		plan.Changes = append(plan.Changes, POSIXAttrChange{
			Attribute: spec.name,
			Before:    spec.current,
			Status:    posixChangeStatus(posixStatusDelete, opts.DryRun),
		})
	}
	plan.HasWrites = len(plan.DeleteAttrs) > 0
	return plan
}

// PlanPOSIXGroupEnable computes the gidNumber change to POSIX-enable group.
func PlanPOSIXGroupEnable(group POSIXGroup, targetGID string, dryRun bool) POSIXPlan {
	plan := POSIXPlan{DN: group.DN}
	changed := group.GIDNumber != targetGID
	status := posixStatusUnchanged
	if changed {
		op := posixStatusReplace
		if group.GIDNumber == "" {
			op = posixStatusAdd
		}
		status = posixChangeStatus(op, dryRun)
		plan.ReplaceAttrs = map[string]string{schema.AttrGIDNumber: targetGID}
		plan.HasWrites = true
	}
	plan.Changes = []POSIXAttrChange{{
		Attribute: schema.AttrGIDNumber,
		Before:    group.GIDNumber,
		After:     targetGID,
		Status:    status,
	}}
	return plan
}

// PlanPOSIXGroupDisable computes the gidNumber deletion to POSIX-disable group.
func PlanPOSIXGroupDisable(group POSIXGroup, dryRun bool) POSIXPlan {
	plan := POSIXPlan{DN: group.DN}
	if group.GIDNumber != "" {
		plan.DeleteAttrs = []string{schema.AttrGIDNumber}
		plan.Changes = []POSIXAttrChange{{
			Attribute: schema.AttrGIDNumber,
			Before:    group.GIDNumber,
			Status:    posixChangeStatus(posixStatusDelete, dryRun),
		}}
		plan.HasWrites = true
	}
	return plan
}

// ApplyPOSIXPlan applies a non-empty [POSIXPlan] as a single atomic LDAP
// Modify operation via mutator.
func ApplyPOSIXPlan(ctx context.Context, mutator Mutator, plan POSIXPlan) error {
	if ctx == nil || isNilInterface(mutator) {
		return fmt.Errorf("apply posix plan: %w: context and mutator required", ErrMalformed)
	}
	changes := make([]adldap.MutationChange, 0, len(plan.ReplaceAttrs)+len(plan.DeleteAttrs)+1)
	if len(plan.AddClasses) > 0 {
		rawClasses := make([][]byte, 0, len(plan.AddClasses))
		for _, c := range plan.AddClasses {
			rawClasses = append(rawClasses, []byte(c))
		}
		changes = append(changes, adldap.MutationChange{
			Operation: adldap.MutationAddValues,
			Attribute: adldap.Attribute{Name: attrObjectClassName, Values: rawClasses},
		})
	}
	for _, name := range slices.Sorted(maps.Keys(plan.ReplaceAttrs)) {
		changes = append(changes, adldap.MutationChange{
			Operation: adldap.MutationReplaceValues,
			Attribute: adldap.Attribute{Name: name, Values: [][]byte{[]byte(plan.ReplaceAttrs[name])}},
		})
	}
	for _, name := range plan.DeleteAttrs {
		changes = append(changes, adldap.MutationChange{
			Operation: adldap.MutationDeleteValues,
			Attribute: adldap.Attribute{Name: name},
		})
	}
	if len(changes) == 0 {
		return nil
	}
	if _, err := ApplyAttributeChanges(ctx, mutator, plan.DN, changes); err != nil {
		return fmt.Errorf("apply posix plan on %q: %w", plan.DN, err)
	}
	return nil
}

func missingPOSIXObjectClasses(existing, required []string) []string {
	if len(required) == 0 {
		return nil
	}
	have := make(map[string]bool, len(existing))
	for _, c := range existing {
		have[strings.ToLower(c)] = true
	}
	var missing []string
	for _, req := range required {
		if !have[strings.ToLower(req)] {
			missing = append(missing, req)
		}
	}
	return missing
}

func resolvePOSIXTarget(current, requested string, explicit bool, fallback string) string {
	if explicit && requested != "" {
		return requested
	}
	if current != "" {
		return current
	}
	return fallback
}

func posixChangeStatus(op string, dryRun bool) string {
	if dryRun {
		return posixStatusPlanned
	}
	return op
}
