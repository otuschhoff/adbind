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
	if !validSSHSelectors(name, alias, domain) {
		return empty, failure(InvalidRequest, sshkeys.ErrInvalid)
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
	localAlias, err := s.sshAlias(alias, indexes)
	if err != nil {
		return empty, err
	}
	if err := s.requireSSHProviders(indexes, host); err != nil {
		return empty, err
	}
	query := sshKeyQuery{name: local, alias: localAlias, host: host}
	return s.findSSHKeys(ctx, indexes, &query)
}

func (s *Service) requireSSHProviders(indexes []int, host bool) error {
	for _, index := range indexes {
		scope := s.scopes[index]
		if sshProvider(scope, host) == nil || scope.DatabaseCheckpoint == nil {
			return failure(Unsupported, errors.New("SSH provider/checkpoint not configured for every selected domain"))
		}
	}
	return nil
}

func validSSHSelectors(selectors ...string) bool {
	for _, text := range selectors {
		if len(text) > sshkeys.MaxName || !utf8.ValidString(text) ||
			strings.ContainsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return false
		}
	}
	return true
}

func (s *Service) sshAlias(alias string, indexes []int) (string, error) {
	if alias == "" {
		return "", nil
	}
	name, selected, err := s.parseName(alias)
	if err != nil || !sshkeys.ValidHost(name) {
		return "", failure(InvalidRequest, sshkeys.ErrInvalid)
	}
	if strings.ContainsAny(alias, "\\@") && (len(selected) != 1 || len(indexes) != 1 || !slices.Contains(indexes, selected[0])) {
		return "", failure(InvalidRequest, errors.New("conflicting SSH host alias domain"))
	}
	return name, nil
}

func sshProvider(scope Scope, host bool) func(context.Context) ([]sshkeys.Record, error) {
	if host {
		return scope.SSHHosts
	}
	return scope.SSHUsers
}

type sshKeyQuery struct {
	name, alias string
	host        bool
	result      sshkeys.Record
	found       bool
	total, size int
}

func (s *Service) findSSHKeys(ctx context.Context, indexes []int, query *sshKeyQuery) (sshkeys.Record, error) {
	var empty sshkeys.Record
	var checks []func(context.Context) error
	for _, index := range indexes {
		check, err := s.collectSSHKeys(ctx, s.scopes[index], query)
		if err != nil {
			return empty, err
		}
		checks = append(checks, check)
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
	if !query.found {
		return empty, failure(NotFound, errors.New("SSH name absent from complete public-key inventory"))
	}
	return query.result, nil
}

func (s *Service) collectSSHKeys(ctx context.Context, scope Scope, query *sshKeyQuery) (func(context.Context) error, error) {
	if err := ctx.Err(); err != nil {
		return nil, classified(err)
	}
	if s.lifetime.Err() != nil {
		return nil, failure(Busy, errors.New("SSH query generation retired"))
	}
	check, err := scope.DatabaseCheckpoint(ctx)
	if err != nil {
		return nil, sshFailure(err)
	}
	if check == nil {
		return nil, failure(Unavailable, errors.New("SSH source checkpoint unavailable"))
	}
	records, err := sshProvider(scope, query.host)(ctx)
	if err != nil {
		return nil, sshFailure(err)
	}
	if query.host {
		records, err = sshkeys.ValidateHosts(records)
	} else {
		records, err = sshkeys.Validate(records)
	}
	if err != nil {
		return nil, sshFailure(err)
	}
	if err := query.addRecords(scope.DNSName, records); err != nil {
		return nil, err
	}
	return check, nil
}

func (query *sshKeyQuery) addRecords(domain string, records []sshkeys.Record) error {
	query.total += len(records)
	for _, record := range records {
		query.size += record.AccountedBytes()
		if query.total > sshkeys.MaxRecords || query.size > sshkeys.MaxBytes {
			return failure(TooLarge, sshkeys.ErrTooLarge)
		}
		if !matchesName(query.name, record.Name, record.Aliases) {
			continue
		}
		if query.alias != "" && !matchesName(query.alias, record.Name, record.Aliases) {
			return failure(InvalidRequest, errors.New("SSH host alias is not published for the requested host"))
		}
		if query.found {
			return failure(Ambiguous, errors.New("SSH name exists in multiple selected domains"))
		}
		query.result, query.found = record, true
		if !query.host {
			query.result.Name += "@" + domain
		}
	}
	return nil
}
