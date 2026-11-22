package identityquery

import (
	"context"
	"errors"

	"github.com/otuschhoff/adbind/pkg/netgroup"
)

// Netgroup returns validated triples for a netgroup. A qualifier limits the
// search to one domain; a match in multiple domains returns Ambiguous rather
// than merging the triples.
func (s *Service) Netgroup(ctx context.Context, name string) ([]netgroup.Triple, error) {
	if ctx == nil || s == nil || s.lifetime == nil {
		return nil, failure(InvalidRequest, errors.New("netgroup context is required"))
	}
	account, scopes, err := s.parseName(name)
	if err != nil {
		return nil, err
	}
	if !netgroup.ValidName(account) {
		return nil, failure(InvalidRequest, errors.New("invalid netgroup name or domain qualifier"))
	}
	if err := ctx.Err(); err != nil {
		return nil, classified(err)
	}
	if s.lifetime.Err() != nil {
		return nil, failure(Busy, errors.New("netgroup generation is retired"))
	}
	for _, index := range scopes {
		if s.scopes[index].Netgroups == nil {
			return nil, failure(Unsupported, errors.New("netgroup directory provider is not configured for every requested domain"))
		}
	}
	return s.readNetgroup(ctx, account, scopes)
}

func (s *Service) readNetgroup(ctx context.Context, account string, scopes []int) ([]netgroup.Triple, error) {
	var result []netgroup.Triple
	found := false
	for _, index := range scopes {
		triples, err := s.scopes[index].Netgroups(ctx, account)
		if ctx.Err() != nil {
			return nil, classified(ctx.Err())
		}
		if errors.Is(err, netgroup.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, netgroupProviderError(err)
		}
		if found {
			return nil, failure(Ambiguous, errors.New("netgroup exists in multiple query domains"))
		}
		triples, err = validateNetgroup(account, triples)
		if err != nil {
			return nil, err
		}
		result, found = triples, true
	}
	if err := ctx.Err(); err != nil {
		return nil, classified(err)
	}
	if s.lifetime.Err() != nil {
		return nil, failure(Busy, errors.New("netgroup generation retired during query"))
	}
	if !found {
		return nil, failure(NotFound, netgroup.ErrNotFound)
	}
	return result, nil
}

func netgroupProviderError(err error) error {
	switch {
	case errors.Is(err, netgroup.ErrSchema):
		return failure(Unsupported, err)
	case errors.Is(err, netgroup.ErrTooLarge):
		return failure(TooLarge, err)
	case errors.Is(err, netgroup.ErrUnstable):
		return failure(Busy, err)
	case CodeOf(err) == NotFound || CodeOf(err) == EnumerationEnd:
		return failure(Unavailable, err)
	default:
		return classified(err)
	}
}

func validateNetgroup(account string, triples []netgroup.Triple) ([]netgroup.Triple, error) {
	if len(triples) > netgroup.MaxTriples {
		return nil, failure(TooLarge, netgroup.ErrTooLarge)
	}
	result, err := netgroup.Resolve([]netgroup.Definition{{Name: account, Triples: triples}}, account)
	if errors.Is(err, netgroup.ErrTooLarge) {
		return nil, failure(TooLarge, err)
	}
	if err != nil {
		return nil, classified(err)
	}
	return result, nil
}
