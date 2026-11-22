package identityquery

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

// OriginalIdentity is a public, single-valued projection, not a raw LDAP/cache
// attribute map. DN and SID must agree with the selected account and owner.
type OriginalIdentity struct {
	Account Account
	DN      string
}

// OriginalIdentity resolves name as either account kind when kind is zero,
// or as the specified User or Group. It returns the POSIX record's DN only
// after verifying domain ownership and agreement with the account's SID.
func (s *Service) OriginalIdentity(ctx context.Context, name string, kind Kind) (OriginalIdentity, error) {
	if kind != 0 && kind != User && kind != Group {
		return OriginalIdentity{}, failure(InvalidRequest, ldapattr.ErrInvalidMapping)
	}
	var result OriginalIdentity
	err := s.Atomic(ctx, func(ctx context.Context) error {
		account, err := s.lookupNameKind(ctx, name, kind)
		if err != nil {
			return err
		}
		qualified, err := s.QualifiedName(account.Domain, account.Name)
		if err != nil {
			return err
		}
		var dn, sid string
		if account.Kind == User {
			user, userErr := s.UserByName(ctx, qualified)
			if userErr != nil {
				return userErr
			}
			dn, sid = user.DN, user.SID
		} else {
			group, groupErr := execute(ctx, s, func(view session) (*ldapattr.GroupInfo, error) {
				group, _, lookupErr := s.groupName(view, qualified)
				return group, lookupErr
			})
			if groupErr != nil {
				return groupErr
			}
			dn, sid = group.DN, group.SID
		}
		canonical, err := ldapattr.CanonicalSID(sid)
		if err != nil || canonical != account.SID {
			return failure(InvalidMapping, ldapattr.ErrInvalidMapping)
		}
		if err := validOwnedDN(dn, account.Domain); err != nil {
			return err
		}
		result = OriginalIdentity{Account: account, DN: dn}
		return nil
	})
	if err != nil {
		return OriginalIdentity{}, err
	}
	return result, nil
}

func validOwnedDN(dn, domain string) error {
	parsed, err := ldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) == 0 || !utf8.ValidString(dn) || strings.ContainsAny(dn, "\x00\r\n") {
		return failure(InvalidMapping, ldapattr.ErrInvalidMapping)
	}
	base, err := ldap.ParseDN("DC=" + strings.ReplaceAll(domain, ".", ",DC="))
	if err != nil || !base.AncestorOfFold(parsed) || !strings.EqualFold(ldapcache.DomainForDN(dn), domain) {
		return failure(InvalidMapping, ldapattr.ErrInvalidMapping)
	}
	return nil
}
