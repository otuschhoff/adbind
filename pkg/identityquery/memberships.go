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
		seen := make(map[MembershipPair]bool)
		size := 0
		add := func(ctx context.Context, group *ldapattr.GroupInfo) error {
			for _, member := range group.Members {
				user, err := s.UserByName(ctx, member)
				if err != nil {
					return required(err)
				}
				pair := MembershipPair{user.Username + "@" + user.Domain, group.Name + "@" + group.Domain}
				if selected != "" && pair.UserName != selected || seen[pair] {
					continue
				}
				n := enumerationRecordOverhead + len(pair.UserName) + len(pair.GroupName)
				if len(result) == EnumerationMaxRecords || n > EnumerationMaxBytes-size {
					return failure(TooLarge, errors.New("membership projection exceeds snapshot budget"))
				}
				size += n
				seen[pair] = true
				result = append(result, pair)
			}
			return nil
		}
		switch {
		case groupName != "":
			group, err := s.NativeGroupByName(ctx, groupName)
			if err != nil {
				return err
			}
			if err := add(ctx, group); err != nil {
				return err
			}
		default:
			return s.enumerateMembershipGroups(ctx, add)
		}
		return s.CheckCurrent(ctx)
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
