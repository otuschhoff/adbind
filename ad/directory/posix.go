package directory

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

const (
	attrGECOS       = "gecos"
	maxPOSIXChanges = 5
)

// POSIXUserAttributes specifies RFC 2307 POSIX attributes to add, replace, or
// delete on an Active Directory user object via [SetUserPOSIXAttributes].
//
// A non-nil integer pointer replaces (or adds) the attribute; a nil pointer
// leaves the attribute untouched unless the corresponding Clear* flag is set.
// A non-nil non-empty string pointer replaces (or adds) the attribute; a
// pointer to "" or a Clear* flag deletes the attribute.
type POSIXUserAttributes struct {
	UIDNumber              *int
	GIDNumber              *int
	LoginShell             *string
	UnixHomeDirectory      *string
	GECOS                  *string
	ClearUIDNumber         bool
	ClearGIDNumber         bool
	ClearLoginShell        bool
	ClearUnixHomeDirectory bool
	ClearGECOS             bool
}

// ListUsedUIDNumbers queries baseDN for all entries with a uidNumber attribute
// and returns a map of numeric UID to sAMAccountName (or empty string if
// sAMAccountName is absent on an entry).
func ListUsedUIDNumbers(ctx context.Context, q Querier, baseDN string) (map[int]string, error) {
	return listUsedPOSIXNumbers(ctx, q, baseDN, schema.AttrUIDNumber)
}

// ListUsedGIDNumbers queries baseDN for all entries with a gidNumber attribute
// and returns a map of numeric GID to sAMAccountName (or empty string if
// sAMAccountName is absent on an entry).
func ListUsedGIDNumbers(ctx context.Context, q Querier, baseDN string) (map[int]string, error) {
	return listUsedPOSIXNumbers(ctx, q, baseDN, schema.AttrGIDNumber)
}

// FindGroupByGID looks up the unique Active Directory group with the given
// RFC 2307 gidNumber under baseDN. Returns [ErrNotFound] when no group matches
// or [ErrAmbiguous] when multiple groups share the gidNumber.
func FindGroupByGID(
	ctx context.Context,
	q Querier,
	baseDN, gidNumber string,
	attrs []string,
) (*adldap.Entry, error) {
	if ctx == nil || isNilInterface(q) {
		return nil, fmt.Errorf("find group by gid: %w: context and querier required", ErrMalformed)
	}
	if err := validateDirectoryDN(baseDN); err != nil {
		return nil, fmt.Errorf("find group by gid base dn: %w", err)
	}
	gidNumber = strings.TrimSpace(gidNumber)
	gid, convErr := strconv.Atoi(gidNumber)
	if convErr != nil || gid < 0 || gid > math.MaxInt32 {
		return nil, fmt.Errorf("find group by gid: %w: invalid gidNumber %q", ErrMalformed, gidNumber)
	}
	gidCanonical := strconv.Itoa(gid)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start find group by gid: %w", err)
	}
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       baseDN,
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       FilterAnd(FilterGroups(), FilterEquals(schema.AttrGIDNumber, gidCanonical)),
		Attributes:   attrs,
	})
	if err != nil {
		return nil, fmt.Errorf("query group gidNumber %q: %w", gidNumber, err)
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	if len(rows) > 1 {
		return nil, fmt.Errorf("gidNumber %q: %w", gidNumber, ErrAmbiguous)
	}
	return ownedEntry(rows[0]), nil
}

func listUsedPOSIXNumbers(ctx context.Context, q Querier, baseDN, attr string) (map[int]string, error) {
	if ctx == nil || isNilInterface(q) {
		return nil, fmt.Errorf("list %s: %w: context and querier required", attr, ErrMalformed)
	}
	if err := validateDirectoryDN(baseDN); err != nil {
		return nil, fmt.Errorf("list %s base dn: %w", attr, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start list %s: %w", attr, err)
	}

	req := adldap.SearchRequest{
		BaseDN:       baseDN,
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		Filter:       "(" + attr + "=*)",
		Attributes:   []string{attr, schema.AttrSAMAccountName},
	}
	entries, err := q.Query(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("query %s under %q: %w", attr, baseDN, err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("finish list %s: %w", attr, ctxErr)
	}

	used := make(map[int]string, len(entries))
	for i := range entries {
		num, sam, ok, decErr := decodePOSIXNumberEntry(&entries[i], attr)
		if decErr != nil {
			return nil, decErr
		}
		if !ok {
			continue
		}
		if existing, exists := used[num]; !exists || preferSAMAccountName(sam, existing) {
			used[num] = sam
		}
	}
	return used, nil
}

func preferSAMAccountName(candidate, existing string) bool {
	if existing == "" {
		return candidate != ""
	}
	if candidate == "" {
		return false
	}
	return compareFold(candidate, existing) < 0
}

func decodePOSIXNumberEntry(entry *adldap.Entry, attr string) (int, string, bool, error) {
	rawNum, numErr := SingleValue(entry, attr)
	if errors.Is(numErr, ErrMissingAttribute) {
		return 0, "", false, nil
	}
	if numErr != nil {
		return 0, "", false, fmt.Errorf("read %s on %q: %w", attr, entry.DN, numErr)
	}
	num, convErr := strconv.Atoi(strings.TrimSpace(rawNum))
	if convErr != nil || num < 0 || num > math.MaxInt32 {
		return 0, "", false, fmt.Errorf("parse %s %q on %q: %w", attr, rawNum, entry.DN, ErrMalformed)
	}
	sam, samErr := SingleValue(entry, schema.AttrSAMAccountName)
	if samErr != nil && !errors.Is(samErr, ErrMissingAttribute) {
		return 0, "", false, fmt.Errorf("read %s on %q: %w", schema.AttrSAMAccountName, entry.DN, samErr)
	}
	return num, sam, true, nil
}

// SetUserPOSIXAttributes atomically adds, replaces, or deletes RFC 2307 POSIX
// attributes on userDN. It rejects empty no-op calls, negative IDs, control
// characters in string values, and contradictory set+clear flags.
func SetUserPOSIXAttributes(
	ctx context.Context,
	mutator Mutator,
	userDN string,
	attrs POSIXUserAttributes,
) error {
	if ctx == nil || isNilInterface(mutator) {
		return fmt.Errorf("set user posix attributes: %w: context and mutator required", ErrMalformed)
	}
	if err := validateDirectoryDN(userDN); err != nil {
		return fmt.Errorf("set user posix attributes dn: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start set user posix attributes: %w", err)
	}

	changes, err := buildPOSIXUserChanges(attrs)
	if err != nil {
		return err
	}
	if len(changes) == 0 {
		return fmt.Errorf("set user posix attributes: %w: at least one attribute change required", ErrMalformed)
	}

	req := adldap.MutationRequest{
		Operation: adldap.MutationModify,
		DN:        userDN,
		Changes:   changes,
	}
	if _, err := mutator.Mutate(ctx, req); err != nil {
		return fmt.Errorf("set posix attributes on %q: %w", userDN, err)
	}
	return nil
}

// SetGroupGIDNumber sets (adds or replaces) gidNumber on groupDN when gidNumber
// is non-nil, or deletes gidNumber when gidNumber is nil.
func SetGroupGIDNumber(
	ctx context.Context,
	mutator Mutator,
	groupDN string,
	gidNumber *int,
) error {
	if ctx == nil || isNilInterface(mutator) {
		return fmt.Errorf("set group gidNumber: %w: context and mutator required", ErrMalformed)
	}
	if err := validateDirectoryDN(groupDN); err != nil {
		return fmt.Errorf("set group gidNumber dn: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start set group gidNumber: %w", err)
	}

	var change adldap.MutationChange
	if gidNumber == nil {
		change = deleteAttributeChange(schema.AttrGIDNumber)
	} else {
		if *gidNumber < 0 || *gidNumber > math.MaxInt32 {
			return fmt.Errorf("set group gidNumber: %w: gidNumber must be between 0 and %d", ErrMalformed, math.MaxInt32)
		}
		change = replaceTextChange(schema.AttrGIDNumber, strconv.Itoa(*gidNumber))
	}

	req := adldap.MutationRequest{
		Operation: adldap.MutationModify,
		DN:        groupDN,
		Changes:   []adldap.MutationChange{change},
	}
	if _, err := mutator.Mutate(ctx, req); err != nil {
		return fmt.Errorf("set gidNumber on %q: %w", groupDN, err)
	}
	return nil
}

func buildPOSIXUserChanges(attrs POSIXUserAttributes) ([]adldap.MutationChange, error) {
	changes := make([]adldap.MutationChange, 0, maxPOSIXChanges)
	var err error
	if changes, err = appendPOSIXIntChange(changes, schema.AttrUIDNumber, attrs.UIDNumber, attrs.ClearUIDNumber); err != nil {
		return nil, err
	}
	if changes, err = appendPOSIXIntChange(changes, schema.AttrGIDNumber, attrs.GIDNumber, attrs.ClearGIDNumber); err != nil {
		return nil, err
	}
	if changes, err = appendPOSIXStringChange(changes, attrLoginShell, attrs.LoginShell, attrs.ClearLoginShell); err != nil {
		return nil, err
	}
	if changes, err = appendPOSIXStringChange(changes, attrUnixHomeDirectory, attrs.UnixHomeDirectory, attrs.ClearUnixHomeDirectory); err != nil {
		return nil, err
	}
	if changes, err = appendPOSIXStringChange(changes, attrGECOS, attrs.GECOS, attrs.ClearGECOS); err != nil {
		return nil, err
	}
	return changes, nil
}

func appendPOSIXIntChange(changes []adldap.MutationChange, name string, val *int, clearAttr bool) ([]adldap.MutationChange, error) {
	if val != nil && clearAttr {
		return nil, fmt.Errorf("set user posix attributes: %w: cannot both set and clear %s", ErrMalformed, name)
	}
	if clearAttr {
		return append(changes, deleteAttributeChange(name)), nil
	}
	if val == nil {
		return changes, nil
	}
	if *val < 0 || *val > math.MaxInt32 {
		return nil, fmt.Errorf("set user posix attributes: %w: %s must be between 0 and %d", ErrMalformed, name, math.MaxInt32)
	}
	return append(changes, replaceTextChange(name, strconv.Itoa(*val))), nil
}

func appendPOSIXStringChange(changes []adldap.MutationChange, name string, val *string, clearAttr bool) ([]adldap.MutationChange, error) {
	if val != nil && *val != "" && clearAttr {
		return nil, fmt.Errorf("set user posix attributes: %w: cannot both set and clear %s", ErrMalformed, name)
	}
	if clearAttr || (val != nil && *val == "") {
		return append(changes, deleteAttributeChange(name)), nil
	}
	if val == nil {
		return changes, nil
	}
	if !utf8.ValidString(*val) || strings.ContainsFunc(*val, unicode.IsControl) {
		return nil, fmt.Errorf("set user posix attributes: %w: %s contains invalid control characters", ErrMalformed, name)
	}
	return append(changes, replaceTextChange(name, *val)), nil
}

func deleteAttributeChange(name string) adldap.MutationChange {
	return adldap.MutationChange{
		Operation: adldap.MutationDeleteValues,
		Attribute: adldap.Attribute{Name: name},
	}
}
