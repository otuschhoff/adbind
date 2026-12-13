package directory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

// ErrAccountExists is returned by [PlanRename] when the requested new
// sAMAccountName is already in use by another object in the domain.
var ErrAccountExists = errors.New("account name already exists in directory")

const (
	filterContainers = "(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=builtinDomain))"
	minMovableRDNs   = 2
)

// MovePlan is the read-only pre-flight result of [PlanMove], suitable for
// dry-run previews and confirmation prompts before invoking [MoveObject].
type MovePlan struct {
	OldDN          string
	NewDN          string
	TargetParentDN string
	SameParent     bool
}

// ParseContainerDN parses a container or OU specification into a validated
// [*adldap.DN] lying within domainBase. Supported forms:
//  1. Full DN within domainBase (e.g. "OU=Engineering,OU=Users,DC=example,DC=com")
//  2. Relative DN without DC= suffix (e.g. "OU=Engineering,OU=Users" -> appends domainBase)
//  3. Slash-separated OU path (e.g. "Users / Engineering" -> "OU=Engineering,OU=Users,<domainBase>")
func ParseContainerDN(raw, domainBase string) (*adldap.DN, error) {
	domainBase = strings.TrimSpace(domainBase)
	if err := validateDirectoryDN(domainBase); err != nil {
		return nil, fmt.Errorf("parse container domain base: %w", err)
	}
	domainDN, err := adldap.ParseDN(domainBase)
	if err != nil {
		return nil, fmt.Errorf("parse container domain base: %w", err)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !utf8.ValidString(trimmed) || strings.ContainsFunc(trimmed, unicode.IsControl) {
		return nil, fmt.Errorf("parse container dn: %w: non-empty container required", ErrMalformed)
	}
	if strings.Contains(trimmed, "=") {
		return parseExplicitOrRelativeContainerDN(trimmed, domainBase, domainDN)
	}
	return parseSlashContainerDN(trimmed, domainBase, domainDN)
}

func parseExplicitOrRelativeContainerDN(trimmed, domainBase string, domainDN *adldap.DN) (*adldap.DN, error) {
	parsed, err := adldap.ParseDN(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse container dn %q: %w", trimmed, ErrMalformed)
	}
	if domainDN.EqualOrAncestorOf(parsed) {
		return parsed, nil
	}
	if hasDCRDN(parsed.RDNs()) {
		return nil, fmt.Errorf("container dn %q outside domain %q: %w", trimmed, domainBase, ErrMalformed)
	}
	combined, err := adldap.ParseDN(trimmed + "," + domainBase)
	if err != nil {
		return nil, fmt.Errorf("parse relative container dn %q: %w", trimmed, ErrMalformed)
	}
	if !domainDN.EqualOrAncestorOf(combined) {
		return nil, fmt.Errorf("container dn %q outside domain %q: %w", combined.String(), domainBase, ErrMalformed)
	}
	return combined, nil
}

func parseSlashContainerDN(trimmed, domainBase string, domainDN *adldap.DN) (*adldap.DN, error) {
	parts := strings.Split(trimmed, "/")
	var b strings.Builder
	b.Grow(len(trimmed) + len(parts)*len("OU=,") + len(domainBase) + 1)
	for i := len(parts) - 1; i >= 0; i-- {
		seg := strings.TrimSpace(parts[i])
		if seg == "" {
			return nil, fmt.Errorf("parse container path %q: %w: empty path segment", trimmed, ErrMalformed)
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString("OU=")
		b.WriteString(adldap.EscapeDNValue(seg))
	}
	b.WriteByte(',')
	b.WriteString(domainBase)
	parsed, err := adldap.ParseDN(b.String())
	if err != nil {
		return nil, fmt.Errorf("parse container path %q: %w", trimmed, ErrMalformed)
	}
	if !domainDN.EqualOrAncestorOf(parsed) {
		return nil, fmt.Errorf("container path %q outside domain %q: %w", trimmed, domainBase, ErrMalformed)
	}
	return parsed, nil
}

func hasDCRDN(rdns []adldap.RelativeDN) bool {
	for _, rdn := range rdns {
		for _, attr := range rdn.Attributes {
			if strings.EqualFold(attr.Type, "dc") {
				return true
			}
		}
	}
	return false
}

// ResolveContainer parses raw via [ParseContainerDN], verifies the target
// exists and is an organizationalUnit, container, or builtinDomain via a
// ScopeBaseObject search, and returns the server's canonical DN string (or
// [ErrNotFound] when absent or not a valid container).
func ResolveContainer(
	ctx context.Context,
	q Querier,
	domainBase, raw string,
) (string, error) {
	if ctx == nil || isNilInterface(q) {
		return "", fmt.Errorf("resolve container: %w: context and querier required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("start resolve container: %w", err)
	}
	targetDN, err := ParseContainerDN(raw, domainBase)
	if err != nil {
		return "", err
	}

	req := adldap.SearchRequest{
		BaseDN:       targetDN.String(),
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       filterContainers,
		Attributes:   []string{attrDistinguishedName},
	}
	rows, err := q.Query(ctx, req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("resolve container %q: %w", targetDN.String(), ctxErr)
		}
		if adldap.IsResultCode(err, adldap.ResultNoSuchObject) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("resolve container %q: %w", targetDN.String(), err)
	}
	if len(rows) == 0 {
		return "", ErrNotFound
	}
	if len(rows) != 1 {
		return "", fmt.Errorf("resolve container %q expected 1 entry, got %d: %w", targetDN.String(), len(rows), ErrMalformed)
	}
	rawDN := rows[0].DN
	if rawDN == "" {
		rawDN = rows[0].Text(attrDistinguishedName)
	}
	canonical, err := adldap.ParseDN(rawDN)
	if err != nil {
		return "", fmt.Errorf("parse resolved container dn %q: %w", rawDN, ErrMalformed)
	}
	if !canonical.EqualFold(targetDN) {
		return "", fmt.Errorf("resolved container dn %q does not match requested %q: %w", canonical.String(), targetDN.String(), ErrMalformed)
	}
	return canonical.String(), nil
}

// PlanMove validates objectDN (must have at least 2 RDNs and lie under
// domainBase), resolves targetOU via [ResolveContainer], preserves the exact
// escaped leaf RDN of objectDN, and returns a [MovePlan] without performing
// any directory write. When the object is already in targetOU, SameParent is
// true and NewDN == OldDN.
func PlanMove(
	ctx context.Context,
	q Querier,
	domainBase, objectDN, targetOU string,
) (MovePlan, error) {
	if ctx == nil || isNilInterface(q) {
		return MovePlan{}, fmt.Errorf("plan move: %w: context and querier required", ErrMalformed)
	}
	domainBase = strings.TrimSpace(domainBase)
	if err := validateDirectoryDN(domainBase); err != nil {
		return MovePlan{}, fmt.Errorf("plan move domain base: %w", err)
	}
	objectDN = strings.TrimSpace(objectDN)
	if err := validateDirectoryDN(objectDN); err != nil {
		return MovePlan{}, fmt.Errorf("plan move object dn: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return MovePlan{}, fmt.Errorf("start plan move: %w", err)
	}

	domainDN, err := adldap.ParseDN(domainBase)
	if err != nil {
		return MovePlan{}, fmt.Errorf("parse plan move domain base: %w", err)
	}
	parsedObj, err := adldap.ParseDN(objectDN)
	if err != nil {
		return MovePlan{}, fmt.Errorf("parse plan move object dn: %w", err)
	}
	rdns := parsedObj.RDNs()
	if len(rdns) < minMovableRDNs || !domainDN.AncestorOf(parsedObj) {
		return MovePlan{}, fmt.Errorf("plan move: %w: object must have at least 2 RDNs and lie under domain base", ErrMalformed)
	}

	targetParentDN, err := ResolveContainer(ctx, q, domainBase, targetOU)
	if err != nil {
		return MovePlan{}, err
	}
	targetParent, err := adldap.ParseDN(targetParentDN)
	if err != nil {
		return MovePlan{}, fmt.Errorf("parse resolved target parent dn: %w", ErrMalformed)
	}
	if parsedObj.EqualOrAncestorOf(targetParent) {
		return MovePlan{}, fmt.Errorf("plan move: %w: cannot move object into itself or a descendant", ErrMalformed)
	}

	oldDN := parsedObj.String()
	oldParent, hasParent := parsedObj.Parent()
	if hasParent && oldParent.EqualFold(targetParent) {
		return MovePlan{
			OldDN:          oldDN,
			NewDN:          oldDN,
			TargetParentDN: targetParentDN,
			SameParent:     true,
		}, nil
	}

	leafRDN := adldap.FormatRDNs(rdns[:1])
	return MovePlan{
		OldDN:          oldDN,
		NewDN:          leafRDN + "," + targetParentDN,
		TargetParentDN: targetParentDN,
		SameParent:     false,
	}, nil
}

// RenamePlan is the read-only pre-flight result of [PlanRename], suitable for
// dry-run previews and confirmation prompts before invoking [RenameGroup].
type RenamePlan struct {
	OldDN      string
	NewDN      string
	OldAccount string
	NewAccount string
	Same       bool
}

// IsSAMAccountNameAvailable reports whether account is unused by any object
// under domainBase.
func IsSAMAccountNameAvailable(
	ctx context.Context,
	q Querier,
	domainBase, account string,
) (bool, error) {
	if ctx == nil || isNilInterface(q) {
		return false, fmt.Errorf("check account availability: %w: context and querier required", ErrMalformed)
	}
	domainBase = strings.TrimSpace(domainBase)
	if err := validateDirectoryDN(domainBase); err != nil {
		return false, fmt.Errorf("check account availability base: %w", err)
	}
	account = strings.TrimSpace(account)
	if account == "" {
		return false, fmt.Errorf("check account availability: %w: account name required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("start check account availability: %w", err)
	}
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       domainBase,
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    1,
		Filter:       FilterEquals(schema.AttrSAMAccountName, account),
		Attributes:   []string{schema.AttrSAMAccountName},
	})
	if err != nil {
		return false, fmt.Errorf("check account availability %q: %w", account, err)
	}
	return len(rows) == 0, nil
}

// PlanRename computes the destination DN for renaming objectDN to CN=newCN
// within its current parent container, detects no-ops against currentSAM, and
// checks sAMAccountName uniqueness across domainBase via
// [IsSAMAccountNameAvailable] when newSAM differs (case-insensitively) from
// currentSAM. Returns [ErrAccountExists] on collision.
func PlanRename(
	ctx context.Context,
	q Querier,
	domainBase, objectDN, currentSAM, newCN, newSAM string,
) (RenamePlan, error) {
	if ctx == nil || isNilInterface(q) {
		return RenamePlan{}, fmt.Errorf("plan rename: %w: context and querier required", ErrMalformed)
	}
	objectDN = strings.TrimSpace(objectDN)
	newCN = strings.TrimSpace(newCN)
	newSAM = strings.TrimSpace(newSAM)
	if newCN == "" {
		return RenamePlan{}, fmt.Errorf("plan rename: %w: new CN required", ErrMalformed)
	}
	if newSAM == "" {
		newSAM = newCN
	}
	parsedObj, err := adldap.ParseDN(objectDN)
	if err != nil {
		return RenamePlan{}, fmt.Errorf("plan rename object dn: %w", ErrMalformed)
	}
	parent, ok := parsedObj.Parent()
	if !ok {
		return RenamePlan{}, fmt.Errorf("plan rename: %w: object DN must have a parent container", ErrMalformed)
	}
	oldDN := adldap.FormatRDNs(parsedObj.RDNs())
	newDN := "CN=" + adldap.EscapeDNValue(newCN) + "," + adldap.FormatRDNs(parent.RDNs())
	if currentSAM == newSAM && strings.EqualFold(oldDN, newDN) {
		return RenamePlan{
			OldDN:      oldDN,
			NewDN:      oldDN,
			OldAccount: currentSAM,
			NewAccount: newSAM,
			Same:       true,
		}, nil
	}
	if !strings.EqualFold(currentSAM, newSAM) {
		avail, availErr := IsSAMAccountNameAvailable(ctx, q, domainBase, newSAM)
		if availErr != nil {
			return RenamePlan{}, availErr
		}
		if !avail {
			return RenamePlan{}, fmt.Errorf("%w: %q", ErrAccountExists, newSAM)
		}
	}
	return RenamePlan{
		OldDN:      oldDN,
		NewDN:      newDN,
		OldAccount: currentSAM,
		NewAccount: newSAM,
		Same:       false,
	}, nil
}
