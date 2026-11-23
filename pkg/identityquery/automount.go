package identityquery

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/otuschhoff/adbind/pkg/automountmap"
)

func automountFailure(err error) error {
	switch {
	case errors.Is(err, automountmap.ErrInvalid):
		return failure(InvalidMapping, err)
	case errors.Is(err, automountmap.ErrTooLarge):
		return failure(TooLarge, err)
	default:
		return databaseFailure(err)
	}
}

// automountMap keeps map/key matching case-sensitive and requires every
// selected scope to certify coverage before absence or uniqueness is known.
func (s *Service) automountMap(ctx context.Context, name string) (automountmap.Map, []func(context.Context) error, error) {
	if s == nil || ctx == nil || s.lifetime == nil {
		return automountmap.Map{}, nil, failure(InvalidRequest, errors.New("automount query requires service and context"))
	}
	local, indexes, err := s.parseName(name)
	if err != nil {
		return automountmap.Map{}, nil, err
	}
	if !automountmap.ValidText(local, automountmap.MaxName, false) {
		return automountmap.Map{}, nil, failure(InvalidRequest, automountmap.ErrInvalid)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return automountmap.Map{}, nil, classified(ctxErr)
	}
	if s.lifetime.Err() != nil {
		return automountmap.Map{}, nil, failure(Busy, errors.New("automount generation retired"))
	}
	if providerErr := s.checkAutomountProviders(indexes); providerErr != nil {
		return automountmap.Map{}, nil, providerErr
	}
	result, checks, found, err := s.collectAutomountMap(ctx, local, indexes)
	if err != nil {
		return automountmap.Map{}, nil, err
	}
	if publicationErr := s.checkAutomountPublication(ctx, checks); publicationErr != nil {
		return automountmap.Map{}, nil, publicationErr
	}
	if !found {
		return automountmap.Map{}, nil, failure(NotFound, errors.New("map absent from complete automount inventory"))
	}
	return result, checks, nil
}

func (s *Service) checkAutomountProviders(indexes []int) error {
	for _, index := range indexes {
		scope := s.scopes[index]
		if scope.Automount == nil || scope.DatabaseCheckpoint == nil {
			return failure(Unsupported, errors.New("automount provider/checkpoint not configured for every selected domain"))
		}
	}
	return nil
}

func (s *Service) collectAutomountMap(
	ctx context.Context,
	local string,
	indexes []int,
) (automountmap.Map, []func(context.Context) error, bool, error) {
	var checks []func(context.Context) error
	var result automountmap.Map
	found := false
	for _, index := range indexes {
		if err := ctx.Err(); err != nil {
			return automountmap.Map{}, nil, false, classified(err)
		}
		if s.lifetime.Err() != nil {
			return automountmap.Map{}, nil, false, failure(Busy, errors.New("automount generation retired"))
		}
		maps, check, err := readAutomountScope(ctx, s.scopes[index])
		if err != nil {
			return automountmap.Map{}, nil, false, err
		}
		checks = append(checks, check)
		for _, m := range maps {
			if m.Name != local {
				continue
			}
			if found {
				return automountmap.Map{}, nil, false, failure(Ambiguous, errors.New("automount map exists in multiple selected domains"))
			}
			result, found = m, true
		}
	}
	return result, checks, found, nil
}

func (s *Service) checkAutomountPublication(ctx context.Context, checks []func(context.Context) error) error {
	for _, check := range checks {
		if err := check(ctx); err != nil {
			return automountFailure(err)
		}
	}
	if err := ctx.Err(); err != nil {
		return classified(err)
	}
	if s.lifetime.Err() != nil {
		return failure(Busy, errors.New("automount generation retired before publication"))
	}
	return nil
}

func readAutomountScope(ctx context.Context, scope Scope) ([]automountmap.Map, func(context.Context) error, error) {
	check, err := scope.DatabaseCheckpoint(ctx)
	if err != nil {
		return nil, nil, automountFailure(err)
	}
	if check == nil {
		return nil, nil, failure(Unavailable, errors.New("automount source checkpoint unavailable"))
	}
	maps, err := scope.Automount(ctx)
	if err != nil {
		return nil, nil, automountFailure(err)
	}
	maps, err = automountmap.Validate(maps)
	if err != nil {
		return nil, nil, automountFailure(err)
	}
	return maps, check, nil
}

// AutomountByName returns the value of a case-sensitive key in a
// case-sensitive map. All selected domains must certify coverage, and the
// map must resolve to a single domain.
func (s *Service) AutomountByName(ctx context.Context, name, key string) (string, error) {
	if !automountmap.ValidText(key, automountmap.MaxKey, false) {
		return "", failure(InvalidRequest, automountmap.ErrInvalid)
	}
	m, _, err := s.automountMap(ctx, name)
	if err != nil {
		return "", err
	}
	var result string
	for _, entry := range m.Entries {
		if entry.Key == key {
			if result != "" {
				return "", failure(Ambiguous, errors.New("automount key has multiple values"))
			}
			result = entry.Information
		}
	}
	if result == "" {
		return "", failure(NotFound, errors.New("key absent from complete automount map"))
	}
	return result, nil
}

// EnumerateAutomount encodes all entries in the resolved map into a detached,
// expiring snapshot. It returns no lease if encoding fails, the byte budget is
// exceeded, or a source checkpoint fails revalidation.
func (s *Service) EnumerateAutomount(ctx context.Context, name string, encode func(automountmap.Entry) ([]byte, error)) (*Enumeration, error) {
	if encode == nil {
		return nil, failure(InvalidRequest, errors.New("automount encoder is required"))
	}
	m, checks, err := s.automountMap(ctx, name)
	if err != nil {
		return nil, err
	}
	size := 0
	records := make([]EnumerationRecord, 0, len(m.Entries))
	for _, entry := range m.Entries {
		data, err := encode(entry)
		if err != nil {
			return nil, err
		}
		n := len(data) + enumerationRecordOverhead
		if n > EnumerationMaxBytes-size {
			return nil, failure(TooLarge, automountmap.ErrTooLarge)
		}
		size += n
		records = append(records, EnumerationRecord{Data: bytes.Clone(data)})
	}
	for _, check := range checks {
		if err := check(ctx); err != nil {
			return nil, automountFailure(err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, classified(err)
	}
	if s.lifetime.Err() != nil {
		return nil, failure(Busy, errors.New("automount generation retired before lease publication"))
	}
	e := &Enumeration{owner: s.lifetime, records: records, bytes: size, checks: checks, expires: time.Now().Add(EnumerationTTL)}
	enumerationLeases.Add(1)
	enumerationBytes.Add(int64(size))
	e.mu.Lock()
	e.timer = time.AfterFunc(EnumerationTTL, e.Close)
	e.stop = context.AfterFunc(s.lifetime, e.Close)
	e.mu.Unlock()
	return e, nil
}
