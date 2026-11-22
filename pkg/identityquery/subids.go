package identityquery

import (
	"context"
	"errors"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/subidranges"
)

func subIDFailure(err error) error {
	switch {
	case errors.Is(err, subidranges.ErrInvalid):
		return failure(InvalidMapping, err)
	case errors.Is(err, subidranges.ErrTooLarge):
		return failure(TooLarge, err)
	default:
		return databaseFailure(err)
	}
}

// SubIDRanges returns the provisioned subordinate UID and GID ranges for
// the named POSIX user, matched by owner DN. It checks for allocation
// collisions across all configured sources, even for a qualified name.
func (s *Service) SubIDRanges(ctx context.Context, name string) (subidranges.Record, error) {
	var empty subidranges.Record
	if s == nil || ctx == nil || s.lifetime == nil || !subidranges.ValidOwnerName(name) {
		return empty, failure(InvalidRequest, errors.New("subordinate ID query requires a bounded owner name, service and context"))
	}
	if err := s.CheckCurrent(ctx); err != nil {
		return empty, err
	}
	_, indexes, err := s.parseName(name)
	if err != nil {
		return empty, err
	}
	for _, index := range indexes {
		if s.scopes[index].SubIDs == nil || s.scopes[index].DatabaseCheckpoint == nil {
			return empty, failure(Unsupported, errors.New("subordinate ID provider/checkpoint not configured for every selected domain"))
		}
	}
	result, err := execute(ctx, s, func(view session) (subidranges.Record, error) {
		user, ownerIndex, userErr := s.userName(view, name)
		if userErr != nil && CodeOf(userErr) != NotFound {
			return empty, userErr
		}
		if userErr == nil {
			if baseErr := directoryquery.ValidateBase(user.DN, s.scopes[ownerIndex].DNSName); baseErr != nil {
				return empty, failure(InvalidMapping, baseErr)
			}
		}
		var records []subidranges.Record
		var checks []func(context.Context) error
		size := 0
		// Validate every configured allocation source, even for a qualified
		// owner, so another served domain cannot hide a colliding interval.
		for _, scope := range s.scopes {
			if scope.SubIDs == nil {
				continue
			}
			if scope.DatabaseCheckpoint == nil {
				return empty, failure(Unsupported, errors.New("subordinate ID source checkpoint not configured"))
			}
			check, checkpointErr := scope.DatabaseCheckpoint(ctx)
			if checkpointErr != nil {
				return empty, subIDFailure(checkpointErr)
			}
			if check == nil {
				return empty, failure(Unavailable, errors.New("subordinate ID source checkpoint unavailable"))
			}
			checks = append(checks, check)
			source, sourceErr := scope.SubIDs(ctx)
			if sourceErr != nil {
				return empty, subIDFailure(sourceErr)
			}
			source, sourceErr = subidranges.Validate(source)
			if sourceErr != nil {
				return empty, subIDFailure(sourceErr)
			}
			for _, record := range source {
				if baseErr := directoryquery.ValidateBase(record.OwnerDN, scope.DNSName); baseErr != nil {
					return empty, failure(InvalidMapping, baseErr)
				}
				if len(records) >= subidranges.MaxRecords || record.AccountedBytes() > subidranges.MaxBytes-size {
					return empty, failure(TooLarge, subidranges.ErrTooLarge)
				}
				size += record.AccountedBytes()
				records = append(records, record)
			}
		}
		records, validationErr := subidranges.Validate(records)
		if validationErr != nil {
			return empty, subIDFailure(validationErr)
		}
		var result subidranges.Record
		found := false
		if userErr == nil {
			owner, ownerErr := ldap.ParseDN(user.DN)
			if ownerErr != nil || len(owner.RDNs) == 0 {
				return empty, failure(InvalidMapping, subidranges.ErrInvalid)
			}
			for _, record := range records {
				dn, recordErr := ldap.ParseDN(record.OwnerDN)
				if recordErr != nil {
					return empty, failure(InvalidMapping, recordErr)
				}
				if owner.EqualFold(dn) {
					result, found = record, true
				}
			}
		}
		for _, check := range checks {
			if checkErr := check(ctx); checkErr != nil {
				return empty, subIDFailure(checkErr)
			}
		}
		if currentErr := s.CheckCurrent(ctx); currentErr != nil {
			return empty, currentErr
		}
		if !found {
			return empty, failure(NotFound, errors.New("owner has no provisioned subordinate ID pair in complete inventory"))
		}
		return result, nil
	})
	if err != nil && CodeOf(err) != NotFound {
		return empty, err
	}
	if current := s.CheckCurrent(ctx); current != nil {
		return empty, current
	}
	return result, err
}
