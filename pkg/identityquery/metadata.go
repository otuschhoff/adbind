package identityquery

import (
	"context"
	"errors"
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

type DomainInfo struct {
	DNSName     string
	NetbiosName string
	SID         string
}

func (s *Service) DomainInfo(ctx context.Context, selector string) (DomainInfo, error) {
	return execute(ctx, s, func(view session) (DomainInfo, error) {
		index, err := s.selectDomain(selector)
		if err != nil {
			return DomainInfo{}, err
		}
		name, err := view.backends[index].GetNetbiosName()
		if err != nil {
			return DomainInfo{}, err
		}
		if err := validNetbiosName(name); err != nil {
			return DomainInfo{}, err
		}
		sid, err := view.backends[index].GetDomainSID()
		if err != nil {
			return DomainInfo{}, err
		}
		sid, err = ldapattr.CanonicalSID(sid)
		if err != nil {
			return DomainInfo{}, err
		}
		return DomainInfo{DNSName: s.scopes[index].DNSName, NetbiosName: name, SID: sid}, nil
	})
}

func validNetbiosName(name string) error {
	if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\x00\r\n\\/@,") {
		return failure(InvalidMapping, ldapattr.ErrInvalidMapping)
	}
	return nil
}

func (s *Service) metadata(ctx context.Context, selector string, sid bool, query func(Backend) (string, error)) (string, error) {
	return execute(ctx, s, func(view session) (string, error) {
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
}

func (s *Service) NetbiosName(ctx context.Context, selector string) (string, error) {
	return s.metadata(ctx, selector, false, func(b Backend) (string, error) { return b.GetNetbiosName() })
}

func (s *Service) DomainSID(ctx context.Context, selector string) (string, error) {
	return s.metadata(ctx, selector, true, func(b Backend) (string, error) { return b.GetDomainSID() })
}

func (s *Service) ComputerSID(ctx context.Context, selector, hostname string) (string, error) {
	if hostname == "" || strings.ContainsAny(hostname, "\x00\r\n\\/@,") {
		return "", failure(InvalidRequest, errors.New("invalid computer name"))
	}
	return s.metadata(ctx, selector, true, func(b Backend) (string, error) { return b.GetComputerSID(hostname) })
}
