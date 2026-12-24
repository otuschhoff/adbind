package gpo

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

const (
	policiesRDNPrefix     = "CN=Policies,CN=System,"
	singleObjectSizeLimit = 2
	gpoObjectFilter       = "(objectClass=" + schema.ObjectClassGroupPolicyContainer + ")"
)

//nolint:gochecknoglobals // Read-only GPO LDAP attribute projection list cloned by directory.Querier.
var gpoLDAPAttributes = []string{
	schema.AttrCN,
	schema.AttrDisplayName,
	schema.AttrGPCFileSysPath,
	schema.AttrFlags,
	schema.AttrVersionNumber,
	schema.AttrGPCMachineExtensionNames,
	schema.AttrGPCUserExtensionNames,
	schema.AttrGPCWQLFilter,
	schema.AttrWhenCreated,
	schema.AttrWhenChanged,
}

// PoliciesBaseDN validates domainBase as a non-root LDAP DN and returns the
// Group Policy container DN: "CN=Policies,CN=System,<domainBase>".
func PoliciesBaseDN(domainBase string) (string, error) {
	trimmed := strings.TrimSpace(domainBase)
	if _, err := adldap.ParseDN(trimmed); err != nil || trimmed == "" {
		return "", fmt.Errorf("%w: invalid domain base DN %q", ErrMalformed, domainBase)
	}
	return policiesRDNPrefix + trimmed, nil
}

// DecodeGPO projects a single groupPolicyContainer LDAP entry into a [GPO].
func DecodeGPO(entry *adldap.Entry) (GPO, error) {
	if entry == nil || strings.TrimSpace(entry.DN) == "" {
		return GPO{}, fmt.Errorf("%w: GPO entry with non-empty DN required", ErrMalformed)
	}
	guid := ExtractGUIDFromDN(entry.DN)
	if cn := entry.Text(schema.AttrCN); cn != "" {
		if normalized, err := NormalizeGUID(cn); err == nil {
			guid = normalized
		}
	}
	flags, err := parseOptionalUint32(entry, schema.AttrFlags)
	if err != nil {
		return GPO{}, err
	}
	version, err := parseOptionalUint32(entry, schema.AttrVersionNumber)
	if err != nil {
		return GPO{}, err
	}
	userVer, compVer := SplitVersion(version)
	displayName := entry.Text(schema.AttrDisplayName)
	if displayName == "" {
		displayName = guid
	}
	return GPO{
		DN:                entry.DN,
		GUID:              guid,
		DisplayName:       displayName,
		FileSysPath:       entry.Text(schema.AttrGPCFileSysPath),
		Flags:             flags,
		Status:            StatusFromFlags(flags),
		VersionNumber:     version,
		UserVersion:       userVer,
		ComputerVersion:   compVer,
		MachineExtensions: ParseExtensionNames(entry.Text(schema.AttrGPCMachineExtensionNames)),
		UserExtensions:    ParseExtensionNames(entry.Text(schema.AttrGPCUserExtensionNames)),
		WQLFilter:         entry.Text(schema.AttrGPCWQLFilter),
		WhenCreated:       entry.Text(schema.AttrWhenCreated),
		WhenChanged:       entry.Text(schema.AttrWhenChanged),
	}, nil
}

// List returns all groupPolicyContainer objects under
// CN=Policies,CN=System,<domainBase>, sorted by display name then GUID.
func List(ctx context.Context, q directory.Querier, domainBase string) ([]GPO, error) {
	if ctx == nil || q == nil {
		return nil, fmt.Errorf("%w: context and querier required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list GPOs: %w", err)
	}
	baseDN, err := PoliciesBaseDN(domainBase)
	if err != nil {
		return nil, err
	}
	entries, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       baseDN,
		Scope:        adldap.ScopeSingleLevel,
		DerefAliases: adldap.NeverDerefAliases,
		Filter:       gpoObjectFilter,
		Attributes:   gpoLDAPAttributes,
	})
	if err != nil {
		return nil, fmt.Errorf("list GPOs under %s: %w", baseDN, err)
	}
	out := make([]GPO, 0, len(entries))
	for i := range entries {
		item, decErr := DecodeGPO(&entries[i])
		if decErr != nil {
			return nil, decErr
		}
		out = append(out, item)
	}
	slices.SortFunc(out, func(a, b GPO) int {
		return cmp.Or(
			compareFoldASCII(a.DisplayName, b.DisplayName),
			cmp.Compare(a.GUID, b.GUID),
		)
	})
	return out, nil
}

func compareFoldASCII(a, b string) int {
	n := min(len(a), len(b))
	for i := range n {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return cmp.Compare(ca, cb)
		}
	}
	return cmp.Compare(len(a), len(b))
}

// GetByGUID fetches one GPO by its GUID (with or without enclosing braces).
func GetByGUID(ctx context.Context, q directory.Querier, domainBase, guid string) (GPO, error) {
	if ctx == nil || q == nil {
		return GPO{}, fmt.Errorf("%w: context and querier required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return GPO{}, fmt.Errorf("get GPO %s: %w", guid, err)
	}
	baseDN, err := PoliciesBaseDN(domainBase)
	if err != nil {
		return GPO{}, err
	}
	normalized, err := NormalizeGUID(guid)
	if err != nil {
		return GPO{}, err
	}
	targetDN := "CN=" + normalized + "," + baseDN
	entries, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       targetDN,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    singleObjectSizeLimit,
		Filter:       gpoObjectFilter,
		Attributes:   gpoLDAPAttributes,
	})
	if err != nil {
		return GPO{}, fmt.Errorf("get GPO %s: %w", normalized, err)
	}
	if len(entries) == 0 {
		return GPO{}, fmt.Errorf("get GPO %s: %w", normalized, directory.ErrNotFound)
	}
	return DecodeGPO(&entries[0])
}

// GetByName fetches one GPO by its exact displayName. Returns
// [directory.ErrNotFound] or [directory.ErrAmbiguous] if zero or multiple GPOs
// share the name.
func GetByName(ctx context.Context, q directory.Querier, domainBase, displayName string) (GPO, error) {
	if ctx == nil || q == nil {
		return GPO{}, fmt.Errorf("%w: context and querier required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return GPO{}, fmt.Errorf("get GPO %q: %w", displayName, err)
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		return GPO{}, fmt.Errorf("%w: GPO displayName required", ErrMalformed)
	}
	baseDN, err := PoliciesBaseDN(domainBase)
	if err != nil {
		return GPO{}, err
	}
	filter := fmt.Sprintf("(&(objectClass=%s)(%s=%s))",
		schema.ObjectClassGroupPolicyContainer,
		schema.AttrDisplayName,
		adldap.EscapeFilter(displayName),
	)
	entries, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       baseDN,
		Scope:        adldap.ScopeSingleLevel,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    singleObjectSizeLimit,
		Filter:       filter,
		Attributes:   gpoLDAPAttributes,
	})
	if err != nil {
		return GPO{}, fmt.Errorf("get GPO %q: %w", displayName, err)
	}
	if len(entries) == 0 {
		return GPO{}, fmt.Errorf("get GPO %q: %w", displayName, directory.ErrNotFound)
	}
	if len(entries) > 1 {
		return GPO{}, fmt.Errorf("get GPO %q: %w", displayName, directory.ErrAmbiguous)
	}
	return DecodeGPO(&entries[0])
}

// ReadLinks reads the gPLink list and gPOptions bitmask on containerDN
// (a domain root, OU, or AD site).
func ReadLinks(ctx context.Context, q directory.Querier, containerDN string) ([]Link, uint32, error) {
	if ctx == nil || q == nil {
		return nil, 0, fmt.Errorf("%w: context and querier required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, fmt.Errorf("read GPO links on %s: %w", containerDN, err)
	}
	trimmedDN := strings.TrimSpace(containerDN)
	if _, err := adldap.ParseDN(trimmedDN); err != nil || trimmedDN == "" {
		return nil, 0, fmt.Errorf("%w: invalid container DN %q", ErrMalformed, containerDN)
	}
	entries, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       trimmedDN,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    singleObjectSizeLimit,
		Filter:       "(objectClass=*)",
		Attributes:   []string{schema.AttrGPLink, schema.AttrGPOptions},
	})
	if err != nil {
		return nil, 0, fmt.Errorf("read GPO links on %s: %w", trimmedDN, err)
	}
	if len(entries) == 0 {
		return nil, 0, fmt.Errorf("read GPO links on %s: %w", trimmedDN, directory.ErrNotFound)
	}
	links := ParseGPLink(entries[0].Text(schema.AttrGPLink))
	gpOptions, err := parseOptionalUint32(&entries[0], schema.AttrGPOptions)
	if err != nil {
		return nil, 0, err
	}
	return links, gpOptions, nil
}

// SetDisplayName updates the displayName attribute on a GPO LDAP object.
func SetDisplayName(ctx context.Context, m directory.Mutator, gpoDN, displayName string) error {
	if ctx == nil || m == nil {
		return fmt.Errorf("%w: context and mutator required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("set GPO displayName on %s: %w", gpoDN, err)
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" || strings.ContainsFunc(displayName, unicode.IsControl) {
		return fmt.Errorf("%w: displayName must be non-empty without control characters", ErrMalformed)
	}
	return replaceSingleAttr(ctx, m, gpoDN, schema.AttrDisplayName, displayName)
}

// SetFlags updates the flags attribute (0=Enabled, 1=User Disabled,
// 2=Computer Disabled, 3=All Disabled) on a GPO LDAP object.
func SetFlags(ctx context.Context, m directory.Mutator, gpoDN string, flags uint32) error {
	if ctx == nil || m == nil {
		return fmt.Errorf("%w: context and mutator required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("set GPO flags on %s: %w", gpoDN, err)
	}
	if flags > FlagsAllDisabled {
		return fmt.Errorf("%w: unsupported GPO flags %d", ErrMalformed, flags)
	}
	return replaceSingleAttr(ctx, m, gpoDN, schema.AttrFlags, strconv.FormatUint(uint64(flags), decimalBase))
}

// BumpVersion reads the current versionNumber on gpoDN, increments the user
// (upper 16 bits) and/or computer (lower 16 bits) counters, writes the updated
// versionNumber to LDAP, and returns the new packed versionNumber. Callers
// modifying SYSVOL files should also write the matching Version into GPT.INI
// using [FormatGPTINI].
func BumpVersion(
	ctx context.Context,
	q directory.Querier,
	m directory.Mutator,
	gpoDN string,
	bumpUser bool,
	bumpComputer bool,
) (uint32, error) {
	if ctx == nil || q == nil || m == nil {
		return 0, fmt.Errorf("%w: context, querier, and mutator required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("bump GPO version on %s: %w", gpoDN, err)
	}
	if !bumpUser && !bumpComputer {
		return 0, fmt.Errorf("%w: at least one of bumpUser or bumpComputer must be true", ErrMalformed)
	}
	trimmedDN := strings.TrimSpace(gpoDN)
	if _, err := adldap.ParseDN(trimmedDN); err != nil || trimmedDN == "" {
		return 0, fmt.Errorf("%w: invalid GPO DN %q", ErrMalformed, gpoDN)
	}
	entries, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       trimmedDN,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    singleObjectSizeLimit,
		Filter:       gpoObjectFilter,
		Attributes:   []string{schema.AttrVersionNumber},
	})
	if err != nil {
		return 0, fmt.Errorf("read GPO version on %s: %w", trimmedDN, err)
	}
	if len(entries) == 0 {
		return 0, fmt.Errorf("read GPO version on %s: %w", trimmedDN, directory.ErrNotFound)
	}
	current, err := parseOptionalUint32(&entries[0], schema.AttrVersionNumber)
	if err != nil {
		return 0, err
	}
	next, err := incrementVersion(current, bumpUser, bumpComputer, trimmedDN)
	if err != nil {
		return 0, err
	}
	if err := replaceSingleAttr(ctx, m, trimmedDN, schema.AttrVersionNumber, strconv.FormatUint(uint64(next), decimalBase)); err != nil {
		return 0, err
	}
	return next, nil
}

func incrementVersion(current uint32, bumpUser, bumpComputer bool, gpoDN string) (uint32, error) {
	userVer, compVer := SplitVersion(current)
	if bumpUser {
		if userVer == math.MaxUint16 {
			return 0, fmt.Errorf("%w: user GPO version counter overflow on %s", ErrMalformed, gpoDN)
		}
		userVer++
	}
	if bumpComputer {
		if compVer == math.MaxUint16 {
			return 0, fmt.Errorf("%w: computer GPO version counter overflow on %s", ErrMalformed, gpoDN)
		}
		compVer++
	}
	return CombineVersion(userVer, compVer), nil
}

// LinkToContainer adds or updates gpoDN in the gPLink attribute of containerDN
// and returns the resulting ordered link slice.
func LinkToContainer(
	ctx context.Context,
	q directory.Querier,
	m directory.Mutator,
	containerDN string,
	gpoDN string,
	enabled bool,
	enforced bool,
) ([]Link, error) {
	if ctx == nil || q == nil || m == nil {
		return nil, fmt.Errorf("%w: context, querier, and mutator required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("link GPO %s on %s: %w", gpoDN, containerDN, err)
	}
	gpoDN = strings.TrimSpace(gpoDN)
	if _, err := adldap.ParseDN(gpoDN); err != nil || !isSafeGPLinkDN(gpoDN) {
		return nil, fmt.Errorf("%w: invalid GPO DN %q", ErrMalformed, gpoDN)
	}
	links, _, err := ReadLinks(ctx, q, containerDN)
	if err != nil {
		return nil, err
	}
	var opts uint32
	if !enabled {
		opts |= LinkOptionDisabled
	}
	if enforced {
		opts |= LinkOptionEnforced
	}
	updated := false
	for i := range links {
		if sameLDAPDN(links[i].DN, gpoDN) {
			links[i].Enabled = enabled
			links[i].Enforced = enforced
			links[i].Options = opts
			updated = true
			break
		}
	}
	if !updated {
		links = append(links, Link{
			DN:       gpoDN,
			GUID:     ExtractGUIDFromDN(gpoDN),
			Enabled:  enabled,
			Enforced: enforced,
			Options:  opts,
			Order:    len(links) + 1,
		})
	}
	if err := replaceSingleAttr(ctx, m, containerDN, schema.AttrGPLink, FormatGPLink(links)); err != nil {
		return nil, err
	}
	return links, nil
}

// UnlinkFromContainer removes gpoDN from the gPLink attribute of containerDN
// and returns the remaining ordered links.
func UnlinkFromContainer(
	ctx context.Context,
	q directory.Querier,
	m directory.Mutator,
	containerDN string,
	gpoDN string,
) ([]Link, error) {
	if ctx == nil || q == nil || m == nil {
		return nil, fmt.Errorf("%w: context, querier, and mutator required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("unlink GPO %s on %s: %w", gpoDN, containerDN, err)
	}
	targetDN := strings.TrimSpace(gpoDN)
	if _, err := adldap.ParseDN(targetDN); err != nil || targetDN == "" {
		return nil, fmt.Errorf("%w: invalid GPO DN %q", ErrMalformed, gpoDN)
	}
	links, _, err := ReadLinks(ctx, q, containerDN)
	if err != nil {
		return nil, err
	}
	remaining := make([]Link, 0, len(links))
	for _, link := range links {
		if sameLDAPDN(link.DN, targetDN) {
			continue
		}
		link.Order = len(remaining) + 1
		remaining = append(remaining, link)
	}
	if len(remaining) == len(links) {
		return remaining, nil
	}
	if len(remaining) == 0 {
		if err := deleteAttr(ctx, m, containerDN, schema.AttrGPLink); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if err := replaceSingleAttr(ctx, m, containerDN, schema.AttrGPLink, FormatGPLink(remaining)); err != nil {
		return nil, err
	}
	return remaining, nil
}

// SetBlockInheritance replaces gPOptions on containerDN with 1 (block
// inheritance) or 0 (inherit).
func SetBlockInheritance(ctx context.Context, m directory.Mutator, containerDN string, block bool) error {
	if ctx == nil || m == nil {
		return fmt.Errorf("%w: context and mutator required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("set GPO block inheritance on %s: %w", containerDN, err)
	}
	var opts uint32
	if block {
		opts = OptionsBlockInheritance
	}
	return replaceSingleAttr(ctx, m, containerDN, schema.AttrGPOptions, strconv.FormatUint(uint64(opts), decimalBase))
}

func parseOptionalUint32(entry *adldap.Entry, attr string) (uint32, error) {
	raw := entry.Text(attr)
	if raw == "" {
		return 0, nil
	}
	parsed, err := strconv.ParseUint(strings.TrimSpace(raw), decimalBase, uint32BitSize)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid %s %q: %w", ErrMalformed, attr, raw, err)
	}
	return uint32(parsed), nil
}

func sameLDAPDN(a, b string) bool {
	if strings.EqualFold(a, b) {
		return true
	}
	parsedA, errA := adldap.ParseDN(strings.TrimSpace(a))
	parsedB, errB := adldap.ParseDN(strings.TrimSpace(b))
	return errA == nil && errB == nil && parsedA.EqualFold(parsedB)
}

func replaceSingleAttr(ctx context.Context, m directory.Mutator, dn, attr, value string) error {
	dn = strings.TrimSpace(dn)
	if _, err := adldap.ParseDN(dn); err != nil || dn == "" {
		return fmt.Errorf("%w: invalid DN %q", ErrMalformed, dn)
	}
	_, err := m.Mutate(ctx, adldap.MutationRequest{
		Operation: adldap.MutationModify,
		DN:        dn,
		Changes: []adldap.MutationChange{{
			Operation: adldap.MutationReplaceValues,
			Attribute: adldap.Attribute{
				Name:   attr,
				Values: [][]byte{[]byte(value)},
			},
		}},
	})
	if err != nil {
		return fmt.Errorf("modify %s on %s: %w", attr, dn, err)
	}
	return nil
}

func deleteAttr(ctx context.Context, m directory.Mutator, dn, attr string) error {
	dn = strings.TrimSpace(dn)
	if _, err := adldap.ParseDN(dn); err != nil || dn == "" {
		return fmt.Errorf("%w: invalid DN %q", ErrMalformed, dn)
	}
	_, err := m.Mutate(ctx, adldap.MutationRequest{
		Operation: adldap.MutationModify,
		DN:        dn,
		Changes: []adldap.MutationChange{{
			Operation: adldap.MutationDeleteValues,
			Attribute: adldap.Attribute{Name: attr},
		}},
	})
	if err != nil {
		return fmt.Errorf("delete %s on %s: %w", attr, dn, err)
	}
	return nil
}
