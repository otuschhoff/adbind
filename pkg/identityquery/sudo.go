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

const invalidSudoUID = ^uint32(0)

// SudoRules returns time-filtered rule candidates from the user's domain,
// not an authorization decision. A UID mismatch returns Denied. Set defaults
// to request defaults rather than ordinary rules.
func (s *Service) SudoRules(ctx context.Context, name string, uid uint32, defaults bool) ([]sudorules.Rule, error) {
	if s == nil || ctx == nil || s.lifetime == nil || uid == invalidSudoUID || !sudorules.ValidText(name, sudorules.MaxName) || strings.ContainsFunc(name, unicode.IsSpace) {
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
	var out queryResult[[]sudorules.Rule]
	err = out.execute(ctx, s, func(view session) ([]sudorules.Rule, error) {
		return s.readSudoCandidates(ctx, view, name, uid, defaults)
	})
	records := out.value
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

func (s *Service) readSudoCandidates(
	ctx context.Context,
	view session,
	name string,
	uid uint32,
	defaults bool,
) ([]sudorules.Rule, error) {
	user, owner, err := s.userName(view, name)
	if err != nil {
		return nil, err
	}
	if user.UID != uid {
		return nil, failure(Denied, errors.New("sudo invoking UID does not match the named directory identity"))
	}
	scope := s.scopes[owner]
	check, err := scope.DatabaseCheckpoint(ctx)
	if err != nil {
		return nil, sudoFailure(err)
	}
	if check == nil {
		return nil, failure(Unavailable, errors.New("sudo source checkpoint unavailable"))
	}
	records, err := scope.Sudo(ctx)
	if err != nil {
		return nil, sudoFailure(err)
	}
	records, err = sudorules.Validate(records)
	if err != nil {
		return nil, sudoFailure(err)
	}
	names := make([]string, 2, 2+2*(1+len(scope.Aliases)))
	names[0], names[1] = user.Username, name
	names = append(names, scope.DNSName+"\\"+user.Username, user.Username+"@"+scope.DNSName)
	for _, alias := range scope.Aliases {
		names = append(names, alias+"\\"+user.Username, user.Username+"@"+alias)
	}
	records = sudorules.Candidates(records, names, uid, defaults, time.Now())
	if err := check(ctx); err != nil {
		return nil, sudoFailure(err)
	}
	if err := ctx.Err(); err != nil {
		return nil, classified(err)
	}
	if s.lifetime.Err() != nil {
		return nil, failure(Busy, errors.New("sudo generation retired before publication"))
	}
	return records, nil
}
