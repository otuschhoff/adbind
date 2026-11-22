package identityquery

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"

	"github.com/otuschhoff/adbind/pkg/sudorules"
)

func sudoFailure(err error) error {
	switch {
	case errors.Is(err, sudorules.ErrInvalid):
		return failure(InvalidMapping, err)
	case errors.Is(err, sudorules.ErrTooLarge):
		return failure(TooLarge, err)
	default:
		return databaseFailure(err)
	}
}

// SudoRules returns time-filtered rule candidates from the user's domain,
// not an authorization decision. A UID mismatch returns Denied. Set defaults
// to request defaults rather than ordinary rules.
func (s *Service) SudoRules(ctx context.Context, name string, uid uint32, defaults bool) ([]sudorules.Rule, error) {
	if s == nil || ctx == nil || s.lifetime == nil || uid == ^uint32(0) || !sudorules.ValidText(name, sudorules.MaxName) || strings.ContainsFunc(name, unicode.IsSpace) {
		return nil, failure(InvalidRequest, errors.New("sudo query requires service, context and bounded user name"))
	}
	if err := ctx.Err(); err != nil {
		return nil, classified(err)
	}
	if s.lifetime.Err() != nil {
		return nil, failure(Busy, errors.New("sudo query generation retired"))
	}
	_, indexes, err := s.parseName(name)
	if err != nil {
		return nil, err
	}
	for _, index := range indexes {
		if s.scopes[index].Sudo == nil || s.scopes[index].DatabaseCheckpoint == nil {
			return nil, failure(Unsupported, errors.New("sudo provider/checkpoint not configured for every selected domain"))
		}
	}
	records, err := execute(ctx, s, func(view session) ([]sudorules.Rule, error) {
		user, owner, userErr := s.userName(view, name)
		if userErr != nil {
			return nil, userErr
		}
		if user.UID != uid {
			return nil, failure(Denied, errors.New("sudo invoking UID does not match the named directory identity"))
		}
		scope := s.scopes[owner]
		check, checkpointErr := scope.DatabaseCheckpoint(ctx)
		if checkpointErr != nil {
			return nil, sudoFailure(checkpointErr)
		}
		if check == nil {
			return nil, failure(Unavailable, errors.New("sudo source checkpoint unavailable"))
		}
		records, rulesErr := scope.Sudo(ctx)
		if rulesErr != nil {
			return nil, sudoFailure(rulesErr)
		}
		records, rulesErr = sudorules.Validate(records)
		if rulesErr != nil {
			return nil, sudoFailure(rulesErr)
		}
		names := []string{user.Username, name}
		for _, alias := range append([]string{scope.DNSName}, scope.Aliases...) {
			names = append(names, alias+"\\"+user.Username, user.Username+"@"+alias)
		}
		records = sudorules.Candidates(records, names, uid, defaults, time.Now())
		if checkErr := check(ctx); checkErr != nil {
			return nil, sudoFailure(checkErr)
		}
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, classified(contextErr)
		}
		if s.lifetime.Err() != nil {
			return nil, failure(Busy, errors.New("sudo generation retired before publication"))
		}
		return records, nil
	})
	if err != nil && CodeOf(err) != NotFound {
		return nil, err
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, classified(contextErr)
	}
	if s.lifetime.Err() != nil {
		return nil, failure(Busy, errors.New("sudo generation retired during final identity fence"))
	}
	return records, err
}
