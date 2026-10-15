package identityquery

import (
	"context"
	"strings"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

type Kind uint8

const (
	User  Kind = 1
	Group Kind = 2
)

type Account struct {
	Name   string
	SID    string
	Kind   Kind
	Domain string
}

type UnixID struct {
	Value uint32
	Kind  Kind
}

func validAccount(name, sid string, kind int) error {
	if !validName(name) {
		return failure(InvalidMapping, ldapattr.ErrInvalidMapping)
	}
	if _, err := ldapattr.CanonicalSID(sid); err != nil {
		return err
	}
	if kind != int(User) && kind != int(Group) {
		return failure(Unsupported, ldapattr.ErrInvalidMapping)
	}
	return nil
}

func (s *Service) accountSID(view session, sid string) (Account, int, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return Account{}, -1, failure(InvalidRequest, err)
	}
	return one(s.all(), func(i int) (Account, error) {
		backend := view.backends[i]
		name, kind, err := backend.LookupSID(canonical)
		if err == nil {
			err = validAccount(name, canonical, kind)
		}
		if err == nil {
			reverse, other, reverseErr := backend.LookupName(name)
			if reverseErr != nil {
				err = required(reverseErr)
			} else if reverse != canonical || other != kind {
				err = failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
			}
		}
		return Account{Name: name, SID: canonical, Kind: Kind(kind), Domain: s.scopes[i].DNSName}, err
	})
}

func (s *Service) LookupSID(ctx context.Context, sid string) (Account, error) {
	return execute(ctx, s, func(view session) (Account, error) {
		result, _, err := s.accountSID(view, sid)
		return result, err
	})
}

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
	return execute(ctx, s, func(view session) (Account, error) {
		account, indexes, err := s.parseName(name)
		if err != nil {
			return Account{}, err
		}
		result, owner, err := one(indexes, func(i int) (Account, error) {
			sid, kind, err := view.backends[i].LookupName(account)
			if err == nil {
				err = validAccount(account, sid, kind)
			}
			if err == nil && expected != 0 && Kind(kind) != expected {
				err = failure(NotFound, ldapattr.ErrIdentityNotFound)
			}
			return Account{Name: account, SID: sid, Kind: Kind(kind), Domain: s.scopes[i].DNSName}, err
		})
		if err != nil {
			return Account{}, err
		}
		reverse, other, err := s.accountSID(view, result.SID)
		if err != nil {
			return Account{}, required(err)
		}
		if owner != other || !strings.EqualFold(reverse.Name, account) || reverse.Kind != result.Kind {
			return Account{}, failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
		}
		return reverse, nil
	})
}

func (s *Service) UserBySID(ctx context.Context, sid string) (*ldapattr.UserInfo, error) {
	return execute(ctx, s, func(view session) (*ldapattr.UserInfo, error) {
		account, owner, err := s.accountSID(view, sid)
		if err != nil {
			return nil, err
		}
		if account.Kind != User {
			return nil, failure(InvalidMapping, ldapattr.ErrInvalidMapping)
		}
		user, err := view.backends[owner].GetUserBySID(account.SID)
		err = required(err)
		if err == nil {
			err = validUser(user)
		}
		if err != nil {
			return nil, err
		}
		reverse, other, err := s.userID(view, user.UID)
		err = required(err)
		if err == nil {
			err = sameUser(user, reverse, owner, other)
		}
		if err != nil {
			return nil, err
		}
		if user.SID != account.SID || !strings.EqualFold(user.Username, account.Name) {
			return nil, failure(InvalidMapping, ldapattr.ErrInvalidMapping)
		}
		if len(s.scopes) > 1 {
			if _, _, err := s.groupID(view, user.GID); err != nil {
				return nil, required(err)
			}
		}
		copy := *user
		copy.Domain = s.scopes[owner].DNSName
		return &copy, nil
	})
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
	return one(s.all(), func(i int) (string, error) {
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
		return sid, err
	})
}

func (s *Service) UnixIDToSID(ctx context.Context, id UnixID) (string, error) {
	return execute(ctx, s, func(view session) (string, error) {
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
}

func (s *Service) SIDToUnixID(ctx context.Context, sid string, kind Kind) (UnixID, error) {
	return execute(ctx, s, func(view session) (UnixID, error) {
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
		reverse, other, err := s.unixSID(view, id)
		if err != nil {
			return UnixID{}, required(err)
		}
		if owner != other || reverse != account.SID {
			return UnixID{}, failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
		}
		return id, nil
	})
}

type SIDSetKind uint8

const (
	TokenSIDs SIDSetKind = iota
	DomainGroupSIDs
	AliasSIDs
)

func (s *Service) SIDs(ctx context.Context, sid string, kind SIDSetKind) ([]string, error) {
	return execute(ctx, s, func(view session) ([]string, error) {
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
		seen := make(map[string]bool)
		var result []string
		if kind == TokenSIDs {
			result = append(result, account.SID)
			seen[account.SID] = true
		}
		for _, candidate := range candidates {
			canonical, err := ldapattr.CanonicalSID(candidate)
			if err != nil {
				return nil, err
			}
			if kind == AliasSIDs && canonical == account.SID {
				return nil, failure(InvalidMapping, ldapattr.ErrInvalidMapping)
			}
			if kind == DomainGroupSIDs && (canonical == account.SID ||
				canonical[:strings.LastIndexByte(canonical, '-')] != account.SID[:strings.LastIndexByte(account.SID, '-')]) {
				continue
			}
			if !seen[canonical] {
				seen[canonical] = true
				result = append(result, canonical)
			}
		}
		return result, nil
	})
}
