package identityquery

import (
	"context"
	"strings"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// Inventories preserve the existing stateless batch API. They do not establish
// complete directory coverage or implement set/get/end cursor leases.
func (s *Service) POSIXUsers(ctx context.Context) ([]*ldapattr.UserInfo, error) {
	return s.users(ctx, true)
}

func (s *Service) UserNames(ctx context.Context) ([]string, error) {
	users, err := s.users(ctx, false)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(users))
	for i, user := range users {
		names[i] = user.Username
	}
	return names, nil
}

func (s *Service) users(ctx context.Context, posix bool) ([]*ldapattr.UserInfo, error) {
	return execute(ctx, s, func(view session) ([]*ldapattr.UserInfo, error) {
		var result []*ldapattr.UserInfo
		seen := make(map[uint32]bool)
		for i, backend := range view.backends {
			var users []*ldapattr.UserInfo
			var err error
			if posix {
				users, err = backend.ListPOSIXUsers()
			} else {
				users, err = backend.ListUsers()
			}
			if err != nil {
				return nil, err
			}
			names := make(map[string]bool)
			for _, user := range users {
				if user == nil || !validName(user.Username) {
					return nil, failure(InvalidMapping, ldapattr.ErrInvalidMapping)
				}
				if strings.EqualFold(user.Username, "root") {
					continue
				}
				key := strings.ToLower(user.Username)
				if names[key] {
					return nil, failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
				}
				names[key] = true
				copy := &ldapattr.UserInfo{Username: user.Username}
				if posix {
					if err := validUser(user); err != nil {
						return nil, err
					}
					if seen[user.UID] {
						return nil, failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
					}
					seen[user.UID] = true
					reverse, owner, err := s.userID(view, user.UID)
					if err != nil {
						return nil, required(err)
					}
					if err := sameUser(user, reverse, i, owner); err != nil {
						return nil, err
					}
					if len(s.scopes) > 1 {
						if _, _, err := s.groupID(view, user.GID); err != nil {
							return nil, required(err)
						}
					}
					*copy = *user
				}
				copy.Domain = s.scopes[i].DNSName
				if len(s.scopes) > 1 {
					copy.Username += "@" + s.scopes[i].DNSName
				}
				result = append(result, copy)
			}
		}
		return result, nil
	})
}

func (s *Service) POSIXGroups(ctx context.Context) ([]*ldapattr.GroupInfo, error) {
	return s.groups(ctx, true)
}

func (s *Service) GroupNames(ctx context.Context) ([]string, error) {
	groups, err := s.groups(ctx, false)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(groups))
	for i, group := range groups {
		names[i] = group.Name
	}
	return names, nil
}

func (s *Service) groups(ctx context.Context, posix bool) ([]*ldapattr.GroupInfo, error) {
	return execute(ctx, s, func(view session) ([]*ldapattr.GroupInfo, error) {
		var result []*ldapattr.GroupInfo
		seen := make(map[uint32]bool)
		for i, backend := range view.backends {
			var groups []*ldapattr.GroupInfo
			var err error
			if posix {
				groups, err = backend.ListPOSIXGroups()
			} else {
				groups, err = backend.ListGroups()
			}
			if err != nil {
				return nil, err
			}
			names := make(map[string]bool)
			for _, group := range groups {
				if group == nil || !validName(group.Name) {
					return nil, failure(InvalidMapping, ldapattr.ErrInvalidMapping)
				}
				if strings.EqualFold(group.Name, "root") {
					continue
				}
				key := strings.ToLower(group.Name)
				if names[key] {
					return nil, failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
				}
				names[key] = true
				copy := &ldapattr.GroupInfo{Name: group.Name}
				if posix {
					if err := validGroup(group); err != nil {
						return nil, err
					}
					if seen[group.GID] {
						return nil, failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
					}
					seen[group.GID] = true
					reverse, owner, err := s.groupID(view, group.GID)
					if err != nil {
						return nil, required(err)
					}
					if err := sameGroup(group, reverse, i, owner); err != nil {
						return nil, err
					}
					copy, err = s.groupMembers(view, group, i)
					if err != nil {
						return nil, err
					}
					copy.Domain = s.scopes[i].DNSName
				}
				if len(s.scopes) > 1 {
					copy.Name += "@" + s.scopes[i].DNSName
				}
				result = append(result, copy)
			}
		}
		return result, nil
	})
}
