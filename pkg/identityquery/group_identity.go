package identityquery

import (
	"context"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// GroupIdentityByName validates identity without resolving unrequested members.
func (s *Service) GroupIdentityByName(ctx context.Context, name string) (*ldapattr.GroupInfo, error) {
	var out queryResult[*ldapattr.GroupInfo]
	err := out.execute(ctx, s, func(view session) (*ldapattr.GroupInfo, error) {
		group, owner, err := s.groupName(view, name)
		if err != nil {
			return nil, err
		}
		groupCopy := *group
		groupCopy.Domain, groupCopy.Members = s.scopes[owner].DNSName, nil
		return &groupCopy, nil
	})
	return out.value, err
}

// GroupIdentityByGID resolves a POSIX GID and verifies the reverse name
// mapping. It leaves Members nil without resolving member identities.
func (s *Service) GroupIdentityByGID(ctx context.Context, gid uint32) (*ldapattr.GroupInfo, error) {
	if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
		return nil, failure(InvalidRequest, err)
	}
	var out queryResult[*ldapattr.GroupInfo]
	err := out.execute(ctx, s, func(view session) (*ldapattr.GroupInfo, error) {
		group, owner, err := s.groupID(view, gid)
		if err != nil {
			return nil, err
		}
		checked, other, err := s.groupName(view, group.Name+"@"+s.scopes[owner].DNSName)
		if err != nil {
			return nil, required(err)
		}
		if err := sameGroup(group, checked, owner, other); err != nil {
			return nil, err
		}
		groupCopy := *checked
		groupCopy.Domain, groupCopy.Members = s.scopes[owner].DNSName, nil
		return &groupCopy, nil
	})
	return out.value, err
}
