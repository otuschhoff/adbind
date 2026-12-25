package identityquery

import (
	"context"
	"errors"
)

// CheckCurrent fences publication by adapters that assemble several typed reads.
func (s *Service) CheckCurrent(ctx context.Context) error {
	if ctx == nil {
		return failure(InvalidRequest, errors.New("query context is required"))
	}
	if err := ctx.Err(); err != nil {
		return classified(err)
	}
	if s == nil || s.lifetime == nil {
		return failure(Unavailable, errors.New("query generation unavailable"))
	}
	if s.lifetime.Err() != nil {
		return failure(Busy, errors.New("query generation retired"))
	}
	return nil
}

// DomainName resolves configured selectors without inventing backend health.
func (s *Service) DomainName(ctx context.Context, selector string) (string, error) {
	if err := s.CheckCurrent(ctx); err != nil {
		return "", err
	}
	index, err := s.selectDomain(selector)
	if err != nil {
		return "", err
	}
	// DNSName is normalized and immutable for the lifetime of the Service, so
	// returning it directly avoids an unnecessary heap clone per call.
	name := s.scopes[index].DNSName
	if err := s.CheckCurrent(ctx); err != nil {
		return "", err
	}
	return name, nil
}

// DomainNames describes configured query scope, not controller/backend health.
func (s *Service) DomainNames(ctx context.Context) ([]string, error) {
	if err := s.CheckCurrent(ctx); err != nil {
		return nil, err
	}
	names := make([]string, len(s.scopes))
	for i, scope := range s.scopes {
		names[i] = scope.DNSName
	}
	if err := s.CheckCurrent(ctx); err != nil {
		return nil, err
	}
	return names, nil
}
