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
			switch {
			case errors.Is(err, netgroup.ErrSchema):
				return nil, failure(Unsupported, err)
			case errors.Is(err, netgroup.ErrTooLarge):
				return nil, failure(TooLarge, err)
			case errors.Is(err, netgroup.ErrUnstable):
				return nil, failure(Busy, err)
			case CodeOf(err) == NotFound || CodeOf(err) == EnumerationEnd:
				return nil, failure(Unavailable, err)
			default:
				return nil, classified(err)
			}
		}
		if found {
			return nil, failure(Ambiguous, errors.New("netgroup exists in multiple query domains"))
		}
		if len(triples) > netgroup.MaxTriples {
			return nil, failure(TooLarge, netgroup.ErrTooLarge)
		}
		triples, err = netgroup.Resolve([]netgroup.Definition{{Name: account, Triples: triples}}, account)
		if err != nil {
			if errors.Is(err, netgroup.ErrTooLarge) {
				return nil, failure(TooLarge, err)
			}
			return nil, classified(err)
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
