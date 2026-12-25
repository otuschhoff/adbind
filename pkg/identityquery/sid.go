package identityquery

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// Kind distinguishes users from groups for identity resolution and ID mapping.
// Native aliases share the Group kind.
type Kind uint8

// Supported account kinds.
const (
	User  Kind = 1
	Group Kind = 2
)

// MS-SAMR SID_NAME_USE values (MS-SAMR §2.2.1.3) accepted from native SID
// name-type providers.
const (
	sidNameUseUser  uint32 = 1 // SidTypeUser
	sidNameUseGroup uint32 = 2 // SidTypeGroup
	sidNameUseAlias uint32 = 4 // SidTypeAlias
)

// Account identifies a directory principal by name, SID, kind, and owning
// DNS domain, without requiring a POSIX ID.
type Account struct {
	Name   string
	SID    string
	Kind   Kind
	Domain string
}

// UnixID holds a numeric POSIX ID and the kind that distinguishes a UID from
// a GID with the same value.
type UnixID struct {
	Value uint32
	Kind  Kind
}

const nativeMembershipLimit = 4096

func validAccount(name, sid string, kind int) (Kind, error) {
	if !validName(name) {
		return 0, failure(InvalidMapping, ldapattr.ErrInvalidMapping)
	}
	if _, err := ldapattr.CanonicalSID(sid); err != nil {
		return 0, fmt.Errorf("validate account SID: %w", err)
	}
	switch kind {
	case int(User):
		return User, nil
	case int(Group):
		return Group, nil
	default:
		return 0, failure(Unsupported, ldapattr.ErrInvalidMapping)
	}
}

func (s *Service) accountSID(view session, sid string) (Account, int, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return Account{}, -1, failure(InvalidRequest, err)
	}
	match, lookupErr := one(s.all(), func(i int) (Account, error) {
		backend := view.backends[i]
		name, kind, err := backend.LookupSID(canonical)
		var accountKind Kind
		if err == nil {
			accountKind, err = validAccount(name, canonical, kind)
		}
		if err == nil {
			reverse, other, reverseErr := backend.LookupName(name)
			if reverseErr != nil {
				err = required(reverseErr)
			} else if reverse != canonical || other != kind {
				err = failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
			}
		}
		return Account{Name: name, SID: canonical, Kind: accountKind, Domain: s.scopes[i].DNSName}, err
	})
	return match.value, match.owner, lookupErr
}

// LookupSID canonicalizes sid and resolves it across configured scopes.
// It verifies that the owning backend maps the account name back to the
// same SID and kind.
func (s *Service) LookupSID(ctx context.Context, sid string) (Account, error) {
	var out queryResult[Account]
	err := out.execute(ctx, s, func(view session) (Account, error) {
		result, _, err := s.accountSID(view, sid)
		return result, err
	})
	return out.value, err
}

// NativeSIDNameType keeps the native SID_NAME_ALIAS distinction out of Kind,
// whose Group value is shared by POSIX groups and aliases.
func (s *Service) NativeSIDNameType(ctx context.Context, sid string) (uint32, error) {
	var out queryResult[uint32]
	err := out.execute(ctx, s, func(view session) (uint32, error) {
		account, owner, err := s.accountSID(view, sid)
		if err != nil {
			return 0, err
		}
		provider, ok := view.backends[owner].(interface {
			NativeSIDNameType(string) (uint32, error)
		})
		if !ok {
			return uint32(account.Kind), nil
		}
		kind, err := provider.NativeSIDNameType(account.SID)
		if err != nil {
			return 0, required(err)
		}
		if account.Kind == User && kind != sidNameUseUser ||
			account.Kind == Group && kind != sidNameUseGroup && kind != sidNameUseAlias {
			return 0, failure(InvalidMapping, ldapattr.ErrInvalidMapping)
		}
		return kind, nil
	})
	return out.value, err
}

// LookupName resolves a qualified or unqualified account name without
// filtering by kind. The reverse SID lookup must agree on name, kind, and
// owning domain.
func (s *Service) LookupName(ctx context.Context, name string) (Account, error) {
	return s.lookupNameKind(ctx, name, 0)
}

// LookupNameKind filters candidates before ambiguity resolution. An account of
// the other class is not evidence of a typed name collision.
func (s *Service) LookupNameKind(ctx context.Context, name string, kind Kind) (Account, error) {
	if kind != User && kind != Group {
		return Account{}, failure(InvalidRequest, ldapattr.ErrInvalidMapping)
	}
	return s.lookupNameKind(ctx, name, kind)
}

func (s *Service) lookupNameKind(ctx context.Context, name string, expected Kind) (Account, error) {
	var out queryResult[Account]
	err := out.execute(ctx, s, func(view session) (Account, error) {
		account, indexes, err := s.parseName(name)
		if err != nil {
			return Account{}, err
		}
		match, err := one(indexes, func(i int) (Account, error) {
			return s.accountByName(view, i, account, expected)
		})
		if err != nil {
			return Account{}, err
		}
		result, owner := match.value, match.owner
		reverse, other, err := s.accountSID(view, result.SID)
		if err != nil {
			return Account{}, required(err)
		}
		if owner != other || !strings.EqualFold(reverse.Name, account) || reverse.Kind != result.Kind {
			return Account{}, failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
		}
		return reverse, nil
	})
	return out.value, err
}

func (s *Service) accountByName(view session, index int, name string, expected Kind) (Account, error) {
	sid, kind, err := view.backends[index].LookupName(name)
	var accountKind Kind
	if err == nil {
		accountKind, err = validAccount(name, sid, kind)
	}
	if err == nil && expected != 0 && accountKind != expected {
		err = failure(NotFound, ldapattr.ErrIdentityNotFound)
	}
	return Account{Name: name, SID: sid, Kind: accountKind, Domain: s.scopes[index].DNSName}, err
}

// UserBySID returns a POSIX user after checking that the SID resolves to a
// user and that the UID maps back to the same identity.
func (s *Service) UserBySID(ctx context.Context, sid string) (*ldapattr.UserInfo, error) {
	var out queryResult[*ldapattr.UserInfo]
	err := out.execute(ctx, s, func(view session) (*ldapattr.UserInfo, error) {
		account, owner, err := s.accountSID(view, sid)
		if err != nil {
			return nil, err
		}
		if account.Kind != User {
			return nil, failure(InvalidMapping, ldapattr.ErrInvalidMapping)
		}
		user, err := view.backends[owner].GetUserBySID(account.SID)
		if err != nil {
			return nil, required(err)
		}
		if err := validUser(user); err != nil {
			return nil, err
		}
		if err := s.checkUserSIDMapping(view, user, account, owner); err != nil {
			return nil, err
		}
		userCopy := *user
		userCopy.Domain = s.scopes[owner].DNSName
		return &userCopy, nil
	})
	return out.value, err
}

func (s *Service) checkUserSIDMapping(view session, user *ldapattr.UserInfo, account Account, owner int) error {
	reverse, other, err := s.userID(view, user.UID)
	if err != nil {
		return required(err)
	}
	if err := sameUser(user, reverse, owner, other); err != nil {
		return err
	}
	if user.SID != account.SID || !strings.EqualFold(user.Username, account.Name) {
		return failure(InvalidMapping, ldapattr.ErrInvalidMapping)
	}
	if len(s.scopes) > 1 {
		_, _, err := s.groupID(view, user.GID)
		return required(err)
	}
	return nil
}

func validID(id UnixID) error {
	if id.Kind != User && id.Kind != Group {
		return failure(InvalidRequest, ldapattr.ErrInvalidMapping)
	}
	if err := ldapattr.ValidatePOSIXID(id.Value, "Unix ID"); err != nil {
		return failure(InvalidRequest, err)
	}
	return nil
}

func (s *Service) unixSID(view session, id UnixID) (string, int, error) {
	if err := validID(id); err != nil {
		return "", -1, err
	}
	match, err := one(s.all(), func(i int) (string, error) {
		var sid string
		var err error
		if id.Kind == User {
			sid, err = view.backends[i].UIDToSID(id.Value)
		} else {
			sid, err = view.backends[i].GIDToSID(id.Value)
		}
		if err == nil {
			sid, err = ldapattr.CanonicalSID(sid)
		}
		if err != nil {
			return sid, fmt.Errorf("resolve identity SID: %w", err)
		}
		return sid, nil
	})
	return match.value, match.owner, err
}

// UnixIDToSID resolves a typed POSIX ID to a canonical SID, verifies the
// reverse ID mapping, and checks the SID's account kind and owning domain.
func (s *Service) UnixIDToSID(ctx context.Context, id UnixID) (string, error) {
	var out queryResult[string]
	err := out.execute(ctx, s, func(view session) (string, error) {
		sid, owner, err := s.unixSID(view, id)
		if err != nil {
			return "", err
		}
		var reverse uint32
		if id.Kind == User {
			reverse, err = view.backends[owner].SIDToUID(sid)
		} else {
			reverse, err = view.backends[owner].SIDToGID(sid)
		}
		if err != nil {
			return "", required(err)
		}
		if reverse != id.Value {
			return "", failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
		}
		account, other, err := s.accountSID(view, sid)
		if err != nil {
			return "", required(err)
		}
		if owner != other || account.Kind != id.Kind {
			return "", failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
		}
		return sid, nil
	})
	return out.value, err
}

// SIDToUnixID resolves a SID to a POSIX ID of the requested kind. A kind
// mismatch is an invalid mapping; the reverse ID lookup must agree on SID
// and owning domain.
func (s *Service) SIDToUnixID(ctx context.Context, sid string, kind Kind) (UnixID, error) {
	var out queryResult[UnixID]
	err := out.execute(ctx, s, func(view session) (UnixID, error) {
		if kind != User && kind != Group {
			return UnixID{}, failure(InvalidRequest, ldapattr.ErrInvalidMapping)
		}
		account, owner, err := s.accountSID(view, sid)
		if err != nil {
			return UnixID{}, err
		}
		if account.Kind != kind {
			return UnixID{}, failure(InvalidMapping, ldapattr.ErrInvalidMapping)
		}
		var value uint32
		if kind == User {
			value, err = view.backends[owner].SIDToUID(account.SID)
		} else {
			value, err = view.backends[owner].SIDToGID(account.SID)
		}
		if err != nil {
			return UnixID{}, required(err)
		}
		id := UnixID{Value: value, Kind: kind}
		if err := s.checkUnixSIDMapping(view, id, account.SID, owner); err != nil {
			return UnixID{}, err
		}
		return id, nil
	})
	return out.value, err
}

func (s *Service) checkUnixSIDMapping(view session, id UnixID, sid string, owner int) error {
	reverse, other, err := s.unixSID(view, id)
	if err != nil {
		return required(err)
	}
	if owner != other || reverse != sid {
		return failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
	}
	return nil
}

// UnixIDsToSIDs preserves input positions (including duplicates). An empty SID
// denotes authoritative absence, never a provider or mapping-validation error.
func (s *Service) UnixIDsToSIDs(ctx context.Context, ids []UnixID) ([]string, error) {
	var out queryResult[[]string]
	err := out.execute(ctx, s, func(view session) ([]string, error) {
		for _, id := range ids {
			if err := validID(id); err != nil {
				return nil, err
			}
		}
		readCtx := context.WithValue(ctx, atomicReadKey{}, atomicRead{s, view})
		result := make([]string, len(ids))
		for i, id := range ids {
			sid, err := s.UnixIDToSID(readCtx, id)
			if CodeOf(err) == NotFound {
				continue
			}
			if err != nil {
				return nil, err
			}
			result[i] = sid
		}
		return result, nil
	})
	return out.value, err
}

// SIDsToUnixIDs uses a zero Kind for an unmapped position. All positive and
// negative rows share the same source views and final generation fence.
func (s *Service) SIDsToUnixIDs(ctx context.Context, sids []string) ([]UnixID, error) {
	var out queryResult[[]UnixID]
	err := out.execute(ctx, s, func(view session) ([]UnixID, error) {
		canonical := make([]string, len(sids))
		for i, sid := range sids {
			var err error
			canonical[i], err = ldapattr.CanonicalSID(sid)
			if err != nil {
				return nil, failure(InvalidRequest, err)
			}
		}
		readCtx := context.WithValue(ctx, atomicReadKey{}, atomicRead{s, view})
		result := make([]UnixID, len(sids))
		for i, sid := range canonical {
			var err error
			result[i], err = s.optionalUnixID(readCtx, view, sid)
			if err != nil {
				return nil, err
			}
		}
		return result, nil
	})
	return out.value, err
}

func (s *Service) optionalUnixID(ctx context.Context, view session, sid string) (UnixID, error) {
	account, _, err := s.accountSID(view, sid)
	if CodeOf(err) == NotFound {
		return UnixID{}, nil
	}
	if err != nil {
		return UnixID{}, err
	}
	id, err := s.SIDToUnixID(ctx, sid, account.Kind)
	if missingUnixMapping(err, account.Kind) {
		return UnixID{}, nil
	}
	return id, err
}

func missingUnixMapping(err error, kind Kind) bool {
	attribute := "uidNumber"
	if kind == Group {
		attribute = "gidNumber"
	}
	var mapping *ldapattr.MappingError
	return errors.Is(err, ldapattr.ErrMissingMapping) && errors.As(err, &mapping) &&
		strings.EqualFold(mapping.Attribute, attribute)
}

// NativeUserSIDs implements wb_gettoken's domain_groups_only distinction.
// Unlike the legacy DomainGroupSIDs projection, the native domain token retains
// the user, primary group and foreign nested groups; it disables local alias
// expansion rather than filtering by SID prefix.
func (s *Service) NativeUserSIDs(ctx context.Context, sid string, domainGroupsOnly bool) ([]string, error) {
	var out queryResult[[]string]
	err := out.execute(ctx, s, func(view session) ([]string, error) {
		account, owner, err := s.accountSID(view, sid)
		if err != nil {
			return nil, err
		}
		if account.Kind != User {
			return nil, failure(InvalidMapping, ldapattr.ErrInvalidMapping)
		}
		var candidates []string
		if backend, ok := view.backends[owner].(interface {
			NativeUserSIDs(string, bool) ([]string, error)
		}); ok {
			candidates, err = backend.NativeUserSIDs(account.SID, domainGroupsOnly)
		} else {
			candidates, err = view.backends[owner].GetUserSIDsBySID(account.SID)
		}
		if err != nil {
			return nil, required(err)
		}
		return nativeTokenSIDs(account.SID, candidates)
	})
	return out.value, err
}

func nativeTokenSIDs(userSID string, candidates []string) ([]string, error) {
	if len(candidates) > nativeMembershipLimit {
		return nil, failure(TooLarge, errors.New("native token exceeds membership limit"))
	}
	result := []string{userSID}
	seen := map[string]bool{userSID: true}
	for _, candidate := range candidates {
		canonical, err := ldapattr.CanonicalSID(candidate)
		if err != nil {
			return nil, fmt.Errorf("normalize membership SID: %w", err)
		}
		if seen[canonical] {
			continue
		}
		if len(result) == nativeMembershipLimit {
			return nil, failure(TooLarge, errors.New("native token exceeds membership limit"))
		}
		result = append(result, canonical)
		seen[canonical] = true
	}
	return result, nil
}

// NativeGroups projects the computed nested token onto POSIX group mappings.
// The POSIX primary GID and the Windows primaryGroupID are independent facts.
// Only an explicitly absent gidNumber may exclude a security group.
func (s *Service) NativeGroups(ctx context.Context, name string) (*Membership, error) {
	var out queryResult[*Membership]
	err := out.execute(ctx, s, func(view session) (*Membership, error) {
		user, owner, err := s.userName(view, name)
		if err != nil {
			return nil, err
		}
		readCtx := context.WithValue(ctx, atomicReadKey{}, atomicRead{s, view})
		sids, err := s.NativeUserSIDs(readCtx, user.SID, false)
		if err != nil {
			return nil, err
		}
		if _, _, err := s.groupID(view, user.GID); err != nil {
			return nil, required(err)
		}
		result := &Membership{User: *user, Primary: user.GID}
		result.User.Domain = s.scopes[owner].DNSName
		if err := s.fillNativeSupplementaryGroups(readCtx, result, sids); err != nil {
			return nil, err
		}
		return result, nil
	})
	return out.value, err
}

func (s *Service) fillNativeSupplementaryGroups(ctx context.Context, result *Membership, sids []string) error {
	seen := map[uint32]bool{result.Primary: true}
	for _, sid := range sids {
		if sid == result.User.SID {
			continue
		}
		id, err := s.SIDToUnixID(ctx, sid, Group)
		if missingUnixMapping(err, Group) {
			continue
		}
		if err != nil {
			return required(err)
		}
		if !seen[id.Value] {
			seen[id.Value] = true
			result.Supplementary = append(result.Supplementary, id.Value)
		}
	}
	return nil
}

func (s *Service) nativeGroupMembers(view session, group *ldapattr.GroupInfo, owner int) (*ldapattr.GroupInfo, error) {
	provider, ok := view.backends[owner].(interface {
		NativeGroupMemberSIDs(string) ([]string, error)
	})
	if !ok {
		return s.groupMembers(view, group, owner)
	}
	sid, err := ldapattr.CanonicalSID(group.SID)
	if err != nil {
		return nil, fmt.Errorf("normalize group SID: %w", err)
	}
	members, err := provider.NativeGroupMemberSIDs(sid)
	if err != nil {
		return nil, required(err)
	}
	if len(members) > nativeMembershipLimit {
		return nil, failure(TooLarge, errors.New("native group exceeds membership limit"))
	}
	groupCopy := *group
	groupCopy.Domain, groupCopy.Members = s.scopes[owner].DNSName, nil
	seen := make(map[string]bool)
	for _, sid := range members {
		name, err := s.nativeMemberName(view, sid)
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(name)
		if !seen[key] {
			seen[key] = true
			groupCopy.Members = append(groupCopy.Members, name)
		}
	}
	return &groupCopy, nil
}

func (s *Service) nativeMemberName(view session, sid string) (string, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return "", fmt.Errorf("normalize member SID: %w", err)
	}
	account, memberOwner, err := s.accountSID(view, canonical)
	if err != nil {
		return "", required(err)
	}
	if account.Kind != User {
		return "", failure(InvalidMapping, ldapattr.ErrInvalidMapping)
	}
	user, actualOwner, err := s.userName(view, account.Name+"@"+account.Domain)
	if err != nil {
		return "", required(err)
	}
	if actualOwner != memberOwner || user.SID != canonical {
		return "", failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
	}
	if len(s.scopes) > 1 {
		return user.Username + "@" + s.scopes[memberOwner].DNSName, nil
	}
	return user.Username, nil
}

// NativeGroupByName flattens nested directory membership for NSS records while
// retaining the legacy GroupByName projection for existing handlers.
func (s *Service) NativeGroupByName(ctx context.Context, name string) (*ldapattr.GroupInfo, error) {
	var out queryResult[*ldapattr.GroupInfo]
	err := out.execute(ctx, s, func(view session) (*ldapattr.GroupInfo, error) {
		group, owner, err := s.groupName(view, name)
		if err != nil {
			return nil, err
		}
		return s.nativeGroupMembers(view, group, owner)
	})
	return out.value, err
}

// NativeGroupByGID verifies the GID and reverse name mapping, then resolves
// flattened native membership when the backend provides it. Otherwise it
// uses the ordinary POSIX member projection.
func (s *Service) NativeGroupByGID(ctx context.Context, gid uint32) (*ldapattr.GroupInfo, error) {
	var out queryResult[*ldapattr.GroupInfo]
	err := out.execute(ctx, s, func(view session) (*ldapattr.GroupInfo, error) {
		if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
			return nil, failure(InvalidRequest, err)
		}
		group, owner, err := s.groupID(view, gid)
		if err != nil {
			return nil, err
		}
		reverse, err := view.backends[owner].GetGroupByName(group.Name)
		if err != nil {
			return nil, required(err)
		}
		if err := validGroup(reverse); err != nil {
			return nil, err
		}
		if err := sameGroup(group, reverse, owner, owner); err != nil {
			return nil, err
		}
		return s.nativeGroupMembers(view, group, owner)
	})
	return out.value, err
}

// NativeAliasSIDs is SAMR-style direct alias membership of an arbitrary SID
// set, not a user-token expansion. A provider must prove the complete result.
func (s *Service) NativeAliasSIDs(ctx context.Context, domainSID string, members []string) ([]string, error) {
	var out queryResult[[]string]
	err := out.execute(ctx, s, func(view session) ([]string, error) {
		if len(members) > nativeMembershipLimit {
			return nil, failure(TooLarge, errors.New("native alias input exceeds membership limit"))
		}
		canonical := make([]string, len(members))
		for i, member := range members {
			var err error
			canonical[i], err = ldapattr.CanonicalSID(member)
			if err != nil {
				return nil, failure(InvalidRequest, err)
			}
		}
		readCtx := context.WithValue(ctx, atomicReadKey{}, atomicRead{s, view})
		info, err := s.DomainBySID(readCtx, domainSID)
		if err != nil {
			return nil, err
		}
		owner := s.aliases[strings.ToLower(info.DNSName)]
		provider, ok := view.backends[owner].(interface {
			NativeAliasSIDs(string, []string) ([]string, error)
		})
		if !ok {
			return nil, failure(Unsupported, errors.New("arbitrary SID-set alias membership provider is unavailable"))
		}
		candidates, err := provider.NativeAliasSIDs(info.SID, canonical)
		if err != nil {
			return nil, fmt.Errorf("look up native alias SIDs: %w", err)
		}
		return nativeAliasesInDomain(info.SID, candidates)
	})
	return out.value, err
}

func nativeAliasesInDomain(domainSID string, candidates []string) ([]string, error) {
	if len(candidates) > nativeMembershipLimit {
		return nil, failure(TooLarge, errors.New("native aliases exceed membership limit"))
	}
	var result []string
	seen := make(map[string]bool)
	for _, candidate := range candidates {
		sid, err := ldapattr.CanonicalSID(candidate)
		if err != nil {
			return nil, fmt.Errorf("normalize alias SID: %w", err)
		}
		if sid[:strings.LastIndexByte(sid, '-')] != domainSID {
			return nil, failure(InvalidMapping, ldapattr.ErrInvalidMapping)
		}
		if !seen[sid] {
			seen[sid] = true
			result = append(result, sid)
		}
	}
	return result, nil
}

// SIDSetKind selects the membership projection returned by SIDs.
type SIDSetKind uint8

// Supported membership projections: token SIDs, same-domain group SIDs, and
// backend-reported alias SIDs.
const (
	TokenSIDs SIDSetKind = iota
	DomainGroupSIDs
	AliasSIDs
)

// SIDs returns distinct canonical SIDs for the specified user. TokenSIDs
// includes the user SID first; DomainGroupSIDs excludes it and filters to
// the user's domain; AliasSIDs uses the backend's alias membership.
func (s *Service) SIDs(ctx context.Context, sid string, kind SIDSetKind) ([]string, error) {
	var out queryResult[[]string]
	err := out.execute(ctx, s, func(view session) ([]string, error) {
		if kind > AliasSIDs {
			return nil, failure(InvalidRequest, ldapattr.ErrInvalidMapping)
		}
		account, owner, err := s.accountSID(view, sid)
		if err != nil {
			return nil, err
		}
		if account.Kind != User {
			return nil, failure(InvalidMapping, ldapattr.ErrInvalidMapping)
		}
		var candidates []string
		if kind == AliasSIDs {
			candidates, err = view.backends[owner].GetUserAliasSIDsBySID(account.SID)
		} else {
			candidates, err = view.backends[owner].GetUserSIDsBySID(account.SID)
		}
		if err != nil {
			return nil, required(err)
		}
		return projectSIDs(account.SID, kind, candidates)
	})
	return out.value, err
}

func projectSIDs(userSID string, kind SIDSetKind, candidates []string) ([]string, error) {
	seen := make(map[string]bool)
	var result []string
	if kind == TokenSIDs {
		result = append(result, userSID)
		seen[userSID] = true
	}
	for _, candidate := range candidates {
		canonical, err := ldapattr.CanonicalSID(candidate)
		if err != nil {
			return nil, fmt.Errorf("normalize group membership SID: %w", err)
		}
		if kind == AliasSIDs && canonical == userSID {
			return nil, failure(InvalidMapping, ldapattr.ErrInvalidMapping)
		}
		if kind == DomainGroupSIDs && (canonical == userSID ||
			canonical[:strings.LastIndexByte(canonical, '-')] != userSID[:strings.LastIndexByte(userSID, '-')]) {
			continue
		}
		if !seen[canonical] {
			seen[canonical] = true
			result = append(result, canonical)
		}
	}
	return result, nil
}
