package identityquery

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func (s *Service) selectDomain(selector string) (int, error) {
	if selector == "" && len(s.scopes) == 1 {
		return 0, nil
	}
	index, found := s.aliases[strings.ToLower(selector)]
	if !found {
		return 0, failure(InvalidRequest, errors.New("unknown metadata domain"))
	}
	return index, nil
}

// DomainInfo identifies a configured domain by its DNS name, validated
// NetBIOS name, and canonical SID.
type DomainInfo struct {
	DNSName     string
	NetbiosName string
	SID         string
}

// ComputerName returns the selected scope's configured NetBIOS computer name.
// It returns Unsupported if the scope does not supply one.
func (s *Service) ComputerName(ctx context.Context, selector string) (string, error) {
	var out queryResult[string]
	err := out.execute(ctx, s, func(session) (string, error) {
		index, err := s.selectDomain(selector)
		if err != nil {
			return "", err
		}
		name := s.scopes[index].ComputerName
		if name == "" {
			return "", failure(Unsupported, errors.New("computer identity is not supplied"))
		}
		if err := validNetbiosName(name); err != nil {
			return "", err
		}
		if len(name) > 15 || strings.ContainsAny(name, " \t.") {
			return "", failure(InvalidMapping, errors.New("computer identity is not a NetBIOS name"))
		}
		return name, nil
	})
	return out.value, err
}

// DomainInfo returns metadata for a configured DNS name or alias, matched
// without regard to case. The selector may be empty for a single-scope service.
func (s *Service) DomainInfo(ctx context.Context, selector string) (DomainInfo, error) {
	var out queryResult[DomainInfo]
	err := out.execute(ctx, s, func(view session) (DomainInfo, error) {
		index, err := s.selectDomain(selector)
		if err != nil {
			return DomainInfo{}, err
		}
		return s.domainInfo(view, index)
	})
	return out.value, err
}

func (s *Service) domainInfo(view session, index int) (DomainInfo, error) {
	name, err := view.backends[index].GetNetbiosName()
	if err != nil {
		return DomainInfo{}, fmt.Errorf("read domain NetBIOS name: %w", err)
	}
	if nameErr := validNetbiosName(name); nameErr != nil {
		return DomainInfo{}, nameErr
	}
	sid, err := view.backends[index].GetDomainSID()
	if err != nil {
		return DomainInfo{}, fmt.Errorf("read domain SID: %w", err)
	}
	sid, err = ldapattr.CanonicalSID(sid)
	if err != nil {
		return DomainInfo{}, fmt.Errorf("validate domain SID: %w", err)
	}
	return DomainInfo{DNSName: s.scopes[index].DNSName, NetbiosName: name, SID: sid}, nil
}

// DomainBySID resolves a canonicalized SID against the domain SIDs of all
// configured scopes and rejects multiple matches.
func (s *Service) DomainBySID(ctx context.Context, sid string) (DomainInfo, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return DomainInfo{}, failure(InvalidRequest, err)
	}
	var out queryResult[DomainInfo]
	queryErr := out.execute(ctx, s, func(view session) (DomainInfo, error) {
		match, err := one(s.all(), func(index int) (DomainInfo, error) {
			info, err := s.domainInfo(view, index)
			if err == nil && info.SID != canonical {
				err = failure(NotFound, ldapattr.ErrIdentityNotFound)
			}
			return info, err
		})
		return match.value, err
	})
	return out.value, queryErr
}

func validNetbiosName(name string) error {
	if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\x00\r\n\\/@,") {
		return failure(InvalidMapping, ldapattr.ErrInvalidMapping)
	}
	return nil
}

func (s *Service) metadata(ctx context.Context, selector string, sid bool, query func(Backend) (string, error)) (string, error) {
	var out queryResult[string]
	err := out.execute(ctx, s, func(view session) (string, error) {
		index, err := s.selectDomain(selector)
		if err != nil {
			return "", err
		}
		value, err := query(view.backends[index])
		if err != nil {
			return "", err
		}
		if sid {
			return ldapattr.CanonicalSID(value)
		}
		if err := validNetbiosName(value); err != nil {
			return "", err
		}
		return value, nil
	})
	return out.value, err
}

// NetbiosName returns the validated NetBIOS name reported by the selected
// domain's backend, not the name or alias used to select it.
func (s *Service) NetbiosName(ctx context.Context, selector string) (string, error) {
	return s.metadata(ctx, selector, false, func(b Backend) (string, error) { return b.GetNetbiosName() })
}

// DomainSID returns the selected domain's SID in canonical form.
func (s *Service) DomainSID(ctx context.Context, selector string) (string, error) {
	return s.metadata(ctx, selector, true, func(b Backend) (string, error) { return b.GetDomainSID() })
}

// ComputerSID looks up hostname in the selected domain and canonicalizes the
// returned SID. An empty or malformed hostname is rejected before lookup.
func (s *Service) ComputerSID(ctx context.Context, selector, hostname string) (string, error) {
	if hostname == "" || strings.ContainsAny(hostname, "\x00\r\n\\/@,") {
		return "", failure(InvalidRequest, errors.New("invalid computer name"))
	}
	return s.metadata(ctx, selector, true, func(b Backend) (string, error) { return b.GetComputerSID(hostname) })
}
