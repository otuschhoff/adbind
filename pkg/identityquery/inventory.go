package identityquery

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func (s *Service) validInventoryIdentity(ctx context.Context, domain, name, sid, dn string, kind Kind) error {
	if err := validOwnedDN(dn, domain); err != nil {
		return err
	}
	if sid == "" {
		return nil
	}
	account, err := s.LookupSID(ctx, sid)
	if err != nil {
		return required(err)
	}
	if account.Kind != kind || !strings.EqualFold(account.Domain, domain) || !strings.EqualFold(account.Name, name) {
		return failure(InvalidMapping, ldapattr.ErrInvalidMapping)
	}
	return nil
}

// POSIXUsers returns a stateless batch of validated POSIX users without
// certifying complete directory coverage or creating a cursor lease.
func (s *Service) POSIXUsers(ctx context.Context) ([]*ldapattr.UserInfo, error) {
	return s.users(ctx, true, false)
}

// UserNames lists user names without requiring POSIX mappings. It omits root
// and appends @domain to names when more than one scope is configured.
func (s *Service) UserNames(ctx context.Context) ([]string, error) {
	users, err := s.users(ctx, false, false)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(users))
	for i, user := range users {
		names[i] = user.Username
	}
	return names, nil
}

func (s *Service) users(ctx context.Context, posix, complete bool) ([]*ldapattr.UserInfo, error) {
	return execute(ctx, s, func(view session) ([]*ldapattr.UserInfo, error) {
		var result []*ldapattr.UserInfo
		seen := make(map[uint32]bool)
		for i, backend := range view.backends {
			var users []*ldapattr.UserInfo
			var err error
			switch {
			case complete:
				inventory, ok := backend.(CompleteInventory)
				if !ok {
					return nil, failure(Unsupported, errors.New("complete user inventory is unavailable"))
				}
				users, err = inventory.CompletePOSIXUsers()
			case posix:
				users, err = backend.ListPOSIXUsers()
			default:
				users, err = backend.ListUsers()
			}
			if err != nil {
				return nil, fmt.Errorf("read user inventory: %w", err)
			}
			if complete && len(users) > EnumerationMaxRecords-len(result) {
				return nil, failure(TooLarge, errors.New("user inventory exceeds record budget"))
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
				userCopy := &ldapattr.UserInfo{Username: user.Username}
				if posix {
					if err := s.validateInventoryUser(ctx, view, user, i, seen, complete); err != nil {
						return nil, err
					}
					*userCopy = *user
				}
				userCopy.Domain = s.scopes[i].DNSName
				if len(s.scopes) > 1 && !complete {
					userCopy.Username += "@" + s.scopes[i].DNSName
				}
				result = append(result, userCopy)
				if complete && len(result) > EnumerationMaxRecords {
					return nil, failure(TooLarge, errors.New("user inventory exceeds record budget"))
				}
			}
		}
		return result, nil
	})
}

func (s *Service) validateInventoryUser(ctx context.Context, view session, user *ldapattr.UserInfo, scope int, seen map[uint32]bool, complete bool) error {
	if err := validUser(user); err != nil {
		return err
	}
	if seen[user.UID] {
		return failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
	}
	seen[user.UID] = true
	reverse, owner, err := s.userID(view, user.UID)
	if err != nil {
		return required(err)
	}
	if err := sameUser(user, reverse, scope, owner); err != nil {
		return err
	}
	if complete {
		if err := s.validInventoryIdentity(ctx, s.scopes[scope].DNSName, user.Username, user.SID, user.DN, User); err != nil {
			return err
		}
	}
	if len(s.scopes) > 1 {
		if _, _, err := s.groupID(view, user.GID); err != nil {
			return required(err)
		}
	}
	return nil
}

// POSIXGroups returns a stateless batch of validated POSIX group records with
// resolved members. Use Enumerate for a snapshot requiring complete coverage.
func (s *Service) POSIXGroups(ctx context.Context) ([]*ldapattr.GroupInfo, error) {
	return s.groups(ctx, true, false)
}

// GroupNames lists group names without requiring POSIX mappings. It omits
// root and appends @domain when more than one scope is configured.
func (s *Service) GroupNames(ctx context.Context) ([]string, error) {
	groups, err := s.groups(ctx, false, false)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(groups))
	for i, group := range groups {
		names[i] = group.Name
	}
	return names, nil
}

func (s *Service) groups(ctx context.Context, posix, complete bool) ([]*ldapattr.GroupInfo, error) {
	return execute(ctx, s, func(view session) ([]*ldapattr.GroupInfo, error) {
		var result []*ldapattr.GroupInfo
		seen := make(map[uint32]bool)
		size := 0
		for i, backend := range view.backends {
			var groups []*ldapattr.GroupInfo
			var err error
			switch {
			case complete:
				inventory, ok := backend.(CompleteInventory)
				if !ok {
					return nil, failure(Unsupported, errors.New("complete group inventory is unavailable"))
				}
				groups, err = inventory.CompletePOSIXGroups()
			case posix:
				groups, err = backend.ListPOSIXGroups()
			default:
				groups, err = backend.ListGroups()
			}
			if err != nil {
				return nil, fmt.Errorf("read group inventory: %w", err)
			}
			if complete && len(groups) > EnumerationMaxRecords-len(result) {
				return nil, failure(TooLarge, errors.New("group inventory exceeds record budget"))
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
				groupCopy := &ldapattr.GroupInfo{Name: group.Name}
				if posix {
					groupCopy, err = s.inventoryGroup(ctx, view, group, i, seen, complete)
					if err != nil {
						return nil, err
					}

					groupCopy.Domain = s.scopes[i].DNSName
				}
				if len(s.scopes) > 1 && !complete {
					groupCopy.Name += "@" + s.scopes[i].DNSName
				}
				if complete {
					n := enumerationRecordOverhead + len(groupCopy.Name) + len(groupCopy.Domain) + len(groupCopy.SID) + len(groupCopy.DN)
					for _, member := range groupCopy.Members {
						n += 16 + len(member)
						if n > EnumerationMaxBytes-size {
							return nil, failure(TooLarge, errors.New("group inventory exceeds snapshot budget"))
						}
					}
					if n > EnumerationMaxBytes-size {
						return nil, failure(TooLarge, errors.New("group inventory exceeds snapshot budget"))
					}
					size += n
				}
				result = append(result, groupCopy)
				if complete && len(result) > EnumerationMaxRecords {
					return nil, failure(TooLarge, errors.New("group inventory exceeds record budget"))
				}
			}
		}
		return result, nil
	})
}

func (s *Service) inventoryGroup(ctx context.Context, view session, group *ldapattr.GroupInfo, scope int, seen map[uint32]bool, complete bool) (*ldapattr.GroupInfo, error) {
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
	if err := sameGroup(group, reverse, scope, owner); err != nil {
		return nil, err
	}
	if !complete {
		return s.groupMembers(view, group, scope)
	}
	if err := s.validInventoryIdentity(ctx, s.scopes[scope].DNSName, group.Name, group.SID, group.DN, Group); err != nil {
		return nil, err
	}
	return s.nativeGroupMembers(view, group, scope)
}
