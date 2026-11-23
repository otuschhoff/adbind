package identityquery

import (
	"context"
	"errors"
	"sort"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// MembershipPair represents one user-to-group edge from the group's flattened
// membership, not one inferred from the user's primary GID.
type MembershipPair struct {
	UserName, GroupName string
}

// Memberships projects the same authoritative flattened members as native
// group records, never inventing an edge from a user's POSIX primary GID.
// Without a group selector, complete group inventory/checkpoints are required.
func (s *Service) Memberships(ctx context.Context, userName, groupName string) ([]MembershipPair, error) {
	var result []MembershipPair
	err := s.Atomic(ctx, func(ctx context.Context) error {
		result = nil
		if err := s.CheckCurrent(ctx); err != nil {
			return err
		}
		selected := ""
		if userName != "" {
			user, err := s.UserByName(ctx, userName)
			if err != nil {
				return err
			}
			selected = user.Username + "@" + user.Domain
		}
		projection := membershipProjection{selected: selected, seen: make(map[MembershipPair]bool)}
		add := func(ctx context.Context, group *ldapattr.GroupInfo) error {
			return projection.addGroup(ctx, s, group)
		}
		err := s.projectMembershipGroups(ctx, groupName, add)
		result = projection.pairs
		return err
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].UserName != result[j].UserName {
			return result[i].UserName < result[j].UserName
		}
		return result[i].GroupName < result[j].GroupName
	})
	return result, nil
}

type membershipProjection struct {
	selected string
	seen     map[MembershipPair]bool
	size     int
	pairs    []MembershipPair
}

func (p *membershipProjection) addGroup(ctx context.Context, s *Service, group *ldapattr.GroupInfo) error {
	for _, member := range group.Members {
		user, err := s.UserByName(ctx, member)
		if err != nil {
			return required(err)
		}
		pair := MembershipPair{UserName: user.Username + "@" + user.Domain, GroupName: group.Name + "@" + group.Domain}
		if p.selected != "" && pair.UserName != p.selected || p.seen[pair] {
			continue
		}
		n := enumerationRecordOverhead + len(pair.UserName) + len(pair.GroupName)
		if len(p.pairs) == EnumerationMaxRecords || n > EnumerationMaxBytes-p.size {
			return failure(TooLarge, errors.New("membership projection exceeds snapshot budget"))
		}
		p.size += n
		p.seen[pair] = true
		p.pairs = append(p.pairs, pair)
	}
	return nil
}

func (s *Service) projectMembershipGroups(ctx context.Context, name string, add func(context.Context, *ldapattr.GroupInfo) error) error {
	if name == "" {
		return s.enumerateMembershipGroups(ctx, add)
	}
	group, err := s.NativeGroupByName(ctx, name)
	if err != nil {
		return err
	}
	if err := add(ctx, group); err != nil {
		return err
	}
	return s.CheckCurrent(ctx)
}

func (s *Service) enumerateMembershipGroups(ctx context.Context, add func(context.Context, *ldapattr.GroupInfo) error) error {
	lease, err := s.Enumerate(ctx, EnumerationEncoder{
		Group: func(ctx context.Context, group *ldapattr.GroupInfo) (EnumerationRecord, error) {
			return EnumerationRecord{}, add(ctx, group)
		},
	})
	if err != nil {
		return err
	}
	defer lease.Close()
	_, err = lease.Page(ctx, s, EnumerationMaxRecords, EnumerationMaxBytes)
	code := CodeOf(err)
	if code == NotFound {
		return failure(Unavailable, errors.New("membership checkpoint disappeared"))
	}
	if err != nil && code != EnumerationEnd {
		return err
	}
	return s.CheckCurrent(ctx)
}
