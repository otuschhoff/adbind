package multidc

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

const (
	attrUSNChanged = "uSNChanged"
	maxRangePages  = 512
)

// Action is a single planned or applied membership change.
type Action struct {
	Action MemberAction
	User   Identity
}

// Diff computes the deterministic sorted GUID merge-diff from current to
// desired. Both slices must be sorted ascending by Identity.GUID without
// duplicates.
func Diff(desired, current []Identity) ([]Action, int, int) {
	actions := []Action{}
	var adds, removes int
	for len(desired) != 0 || len(current) != 0 {
		switch {
		case len(current) == 0 || (len(desired) != 0 && desired[0].GUID < current[0].GUID):
			actions = append(actions, Action{Action: ActionAdd, User: desired[0]})
			desired = desired[1:]
			adds++
		case len(desired) == 0 || current[0].GUID < desired[0].GUID:
			actions = append(actions, Action{Action: ActionRemove, User: current[0]})
			current = current[1:]
			removes++
		default:
			desired, current = desired[1:], current[1:]
		}
	}
	return actions, adds, removes
}

// CheckDrift verifies that every action in fresh (computed from a live
// controller refresh) was explicitly authorized in approved, and returns the
// subset of approved actions that still apply.
func CheckDrift(approved, fresh []Action) ([]Action, error) {
	allowed := make(map[string]MemberAction, len(approved))
	for _, a := range approved {
		allowed[a.User.GUID] = a.Action
	}
	for _, a := range fresh {
		if allowed[a.User.GUID] != a.Action {
			return nil, ErrDrift
		}
	}
	retained := make([]Action, 0, len(approved))
	for _, a := range approved {
		if _, ok := slices.BinarySearchFunc(fresh, a.User.GUID, func(x Action, guid string) int {
			return strings.Compare(x.User.GUID, guid)
		}); ok {
			retained = append(retained, a)
		}
	}
	return retained, nil
}

// VersionedMemberOptions customizes [ReadVersionedMembersWithOptions].
type VersionedMemberOptions struct {
	// Filter overrides the default group filter (e.g. to pin objectGUID).
	Filter string
	// Attributes overrides the non-member attributes requested on each page
	// (uSNChanged and the current member/member;range=... attribute are always
	// included).
	Attributes []string
	// RequireNonEmpty rejects an empty member page (including empty groups).
	RequireNonEmpty bool
	// VerifyRow validates each returned page entry before extracting values.
	VerifyRow func(entry *adldap.Entry) error
}

// ReadVersionedMembers reads the complete ranged member DN list of groupDN
// while asserting that uSNChanged stays identical across every page (and
// matches expectedUSN when non-empty). It returns the canonical sorted member
// DNs and the observed uSNChanged string.
func ReadVersionedMembers(
	ctx context.Context,
	q directory.Querier,
	groupDN string,
	maxLinks int,
	expectedUSN string,
	verifyRow func(entry *adldap.Entry) error,
) ([]string, string, error) {
	return ReadVersionedMembersWithOptions(ctx, q, groupDN, maxLinks, expectedUSN, VersionedMemberOptions{
		VerifyRow: verifyRow,
	})
}

// ReadVersionedMembersWithOptions reads the complete ranged member DN list of
// groupDN with custom filter, attribute projection, and per-page verification
// while asserting that uSNChanged stays identical across every page.
func ReadVersionedMembersWithOptions(
	ctx context.Context,
	q directory.Querier,
	groupDN string,
	maxLinks int,
	expectedUSN string,
	opts VersionedMemberOptions,
) ([]string, string, error) {
	if maxLinks <= 0 {
		return nil, "", ErrLinkLimit
	}
	filter := opts.Filter
	if filter == "" {
		filter = directory.FilterGroups()
	}
	baseAttrs := opts.Attributes
	if len(baseAttrs) == 0 {
		baseAttrs = []string{schema.AttrObjectGUID, schema.AttrObjectSID, schema.AttrSAMAccountName, "groupType", attrUSNChanged}
	}

	links := []string{}
	seen := make(map[string]struct{})
	version := expectedUSN
	requestAttr := schema.AttrMember
	expectedStart := 0

	for range maxRangePages {
		entry, usn, err := readVersionedMemberPage(ctx, q, groupDN, filter, baseAttrs, requestAttr, version, opts.VerifyRow)
		if err != nil {
			return nil, "", err
		}
		version = usn

		chunk, err := directory.ExtractRangedChunk(entry, schema.AttrMember, expectedStart)
		if err != nil {
			return nil, "", fmt.Errorf("extract ranged member chunk: %w", err)
		}
		if opts.RequireNonEmpty && len(chunk.Values) == 0 {
			return nil, "", directory.ErrMalformed
		}
		links, err = appendVersionedMemberLinks(links, seen, chunk.Values, maxLinks)
		if err != nil {
			return nil, "", err
		}
		if chunk.Complete {
			slices.Sort(links)
			return links, version, nil
		}
		expectedStart = chunk.High + 1
		requestAttr = fmt.Sprintf("%s;range=%d-*", schema.AttrMember, expectedStart)
	}
	return nil, "", ErrLinkLimit
}

func readVersionedMemberPage(
	ctx context.Context,
	q directory.Querier,
	groupDN, filter string,
	baseAttrs []string,
	requestAttr, expectedVersion string,
	verifyRow func(entry *adldap.Entry) error,
) (*adldap.Entry, string, error) {
	attrs := make([]string, 0, len(baseAttrs)+1)
	attrs = append(attrs, baseAttrs...)
	attrs = append(attrs, requestAttr)
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       groupDN,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    2,
		Filter:       filter,
		Attributes:   attrs,
	})
	if err != nil {
		return nil, "", fmt.Errorf("query versioned member page %q: %w", groupDN, err)
	}
	if len(rows) != 1 {
		return nil, "", directory.ErrMalformed
	}
	if verifyRow != nil {
		if verifyErr := verifyRow(&rows[0]); verifyErr != nil {
			return nil, "", verifyErr
		}
	}
	usn := strings.TrimSpace(rows[0].Text(attrUSNChanged))
	if usn == "" {
		return nil, "", directory.ErrMalformed
	}
	if _, parseErr := strconv.ParseUint(usn, 10, 64); parseErr != nil {
		return nil, "", directory.ErrMalformed
	}
	if expectedVersion != "" && expectedVersion != usn {
		return nil, "", ErrUSNChanged
	}
	return &rows[0], usn, nil
}

func appendVersionedMemberLinks(
	links []string,
	seen map[string]struct{},
	values [][]byte,
	maxLinks int,
) ([]string, error) {
	for _, raw := range values {
		parsed, parseErr := adldap.ParseDN(string(raw))
		if parseErr != nil || len(parsed.RDNs()) == 0 {
			return nil, directory.ErrMalformed
		}
		canon := parsed.String()
		key := strings.ToLower(canon)
		if _, dup := seen[key]; dup {
			return nil, directory.ErrMalformed
		}
		if len(links) >= maxLinks {
			return nil, ErrLinkLimit
		}
		seen[key] = struct{}{}
		links = append(links, canon)
	}
	return links, nil
}
