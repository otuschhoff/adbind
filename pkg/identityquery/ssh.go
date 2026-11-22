package identityquery

import (
	"context"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/pkg/sshkeys"
)

func sshFailure(err error) error {
	switch {
	case errors.Is(err, sshkeys.ErrInvalid):
		return failure(InvalidMapping, err)
	case errors.Is(err, sshkeys.ErrTooLarge):
		return failure(TooLarge, err)
	default:
		return databaseFailure(err)
	}
}

// SSHUserKeys looks up a public-key record by user name or alias, ignoring
// case. An explicit domain must agree with any name qualifier. The returned
// name is qualified with the owning DNS domain.
func (s *Service) SSHUserKeys(ctx context.Context, name, domain string) (sshkeys.Record, error) {
	return s.sshKeys(ctx, name, "", domain, false)
}

// SSHHostKeys looks up a host public-key record by name or alias, ignoring
// case. If alias is supplied, it must also match the returned record's name
// or a published alias.
func (s *Service) SSHHostKeys(ctx context.Context, name, alias, domain string) (sshkeys.Record, error) {
	return s.sshKeys(ctx, name, alias, domain, true)
}

func (s *Service) sshKeys(ctx context.Context, name, alias, domain string, host bool) (sshkeys.Record, error) {
	empty := sshkeys.Record{}
	if s == nil || ctx == nil || s.lifetime == nil {
		return empty, failure(InvalidRequest, errors.New("SSH queries require a service and context"))
	}
	if err := ctx.Err(); err != nil {
		return empty, classified(err)
	}
	for _, text := range []string{name, alias, domain} {
		if len(text) > sshkeys.MaxName || !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return empty, failure(InvalidRequest, sshkeys.ErrInvalid)
		}
	}
	if domain != "" {
		var err error
		name, err = s.QualifiedName(domain, name)
		if err != nil {
			return empty, err
		}
	}
	local, indexes, err := s.databaseScopes(ctx, name)
	if err != nil {
		return empty, err
	}
	if !sshkeys.ValidName(local) || name == "" || host && !sshkeys.ValidHost(local) {
		return empty, failure(InvalidRequest, sshkeys.ErrInvalid)
	}
	var localAlias string
	if alias != "" {
		var selected []int
		localAlias, selected, err = s.parseName(alias)
		if err != nil || !sshkeys.ValidHost(localAlias) {
			return empty, failure(InvalidRequest, sshkeys.ErrInvalid)
		}
		if strings.ContainsAny(alias, "\\@") && (len(selected) != 1 || len(indexes) != 1 || !slices.Contains(indexes, selected[0])) {
			return empty, failure(InvalidRequest, errors.New("conflicting SSH host alias domain"))
		}
	}
	provider := func(scope Scope) func(context.Context) ([]sshkeys.Record, error) {
		if host {
			return scope.SSHHosts
		}
		return scope.SSHUsers
	}
	for _, index := range indexes {
		if provider(s.scopes[index]) == nil || s.scopes[index].DatabaseCheckpoint == nil {
			return empty, failure(Unsupported, errors.New("SSH provider/checkpoint not configured for every selected domain"))
		}
	}
	var result sshkeys.Record
	found, total, size := false, 0, 0
	var checks []func(context.Context) error
	for _, index := range indexes {
		if err := ctx.Err(); err != nil {
			return empty, classified(err)
		}
		if s.lifetime.Err() != nil {
			return empty, failure(Busy, errors.New("SSH query generation retired"))
		}
		scope := s.scopes[index]
		check, err := scope.DatabaseCheckpoint(ctx)
		if err != nil {
			return empty, sshFailure(err)
		}
		if check == nil {
			return empty, failure(Unavailable, errors.New("SSH source checkpoint unavailable"))
		}
		checks = append(checks, check)
		records, err := provider(scope)(ctx)
		if err != nil {
			return empty, sshFailure(err)
		}
		if host {
			records, err = sshkeys.ValidateHosts(records)
		} else {
			records, err = sshkeys.Validate(records)
		}
		if err != nil {
			return empty, sshFailure(err)
		}
		total += len(records)
		for _, record := range records {
			size += record.AccountedBytes()
			if total > sshkeys.MaxRecords || size > sshkeys.MaxBytes {
				return empty, failure(TooLarge, sshkeys.ErrTooLarge)
			}
			if !matchesName(local, record.Name, record.Aliases) {
				continue
			}
			if localAlias != "" && !matchesName(localAlias, record.Name, record.Aliases) {
				return empty, failure(InvalidRequest, errors.New("SSH host alias is not published for the requested host"))
			}
			if found {
				return empty, failure(Ambiguous, errors.New("SSH name exists in multiple selected domains"))
			}
			result, found = record, true
			if !host {
				result.Name += "@" + scope.DNSName
			}
		}
	}
	for _, check := range checks {
		if err := check(ctx); err != nil {
			return empty, sshFailure(err)
		}
	}
	if err := ctx.Err(); err != nil {
		return empty, classified(err)
	}
	if s.lifetime.Err() != nil {
		return empty, failure(Busy, errors.New("SSH query generation retired before publication"))
	}
	if !found {
		return empty, failure(NotFound, errors.New("SSH name absent from complete public-key inventory"))
	}
	return result, nil
}
