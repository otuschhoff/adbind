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
func Diff(desired, current []Identity) (actions []Action, adds, removes int) {
	actions = []Action{}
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
	if maxLinks <= 0 {
		return nil, "", ErrLinkLimit
	}
	links := []string{}
	seen := make(map[string]struct{})
	version := expectedUSN
	requestAttr := schema.AttrMember
	expectedStart := 0

	for range maxRangePages {
		rows, err := q.Query(ctx, adldap.SearchRequest{
			BaseDN:       groupDN,
			Scope:        adldap.ScopeBaseObject,
			DerefAliases: adldap.NeverDerefAliases,
			SizeLimit:    2,
			Filter:       directory.FilterGroups(),
			Attributes:   []string{schema.AttrObjectGUID, schema.AttrObjectSID, schema.AttrSAMAccountName, "groupType", attrUSNChanged, requestAttr},
		})
		if err != nil || len(rows) != 1 {
			return nil, "", directory.ErrMalformed
		}
		if verifyRow != nil {
			if err := verifyRow(&rows[0]); err != nil {
				return nil, "", err
			}
		}
		usn := strings.TrimSpace(rows[0].Text(attrUSNChanged))
		if usn == "" {
			return nil, "", directory.ErrMalformed
		}
		if _, parseErr := strconv.ParseUint(usn, 10, 64); parseErr != nil {
			return nil, "", directory.ErrMalformed
		}
		if version == "" {
			version = usn
		} else if version != usn {
			return nil, "", ErrUSNChanged
		}

		chunk, err := directory.ExtractRangedChunk(&rows[0], schema.AttrMember, expectedStart)
		if err != nil {
			return nil, "", err
		}
		for _, raw := range chunk.Values {
			parsed, parseErr := adldap.ParseDN(string(raw))
			if parseErr != nil || len(parsed.RDNs()) == 0 {
				return nil, "", directory.ErrMalformed
			}
			canon := parsed.String()
			key := strings.ToLower(canon)
			if _, dup := seen[key]; dup {
				return nil, "", directory.ErrMalformed
			}
			if len(links) >= maxLinks {
				return nil, "", ErrLinkLimit
			}
			seen[key] = struct{}{}
			links = append(links, canon)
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
