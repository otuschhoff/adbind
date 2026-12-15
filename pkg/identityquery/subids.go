package identityquery

import (
	"context"
	"errors"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/subidranges"
	"github.com/otuschhoff/ldap/v3"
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
	var out queryResult[subidranges.Record]
	err = out.execute(ctx, s, func(view session) (subidranges.Record, error) {
		return s.lookupSubIDs(ctx, view, name)
	})
	result := out.value
	if err != nil && CodeOf(err) != NotFound {
		return empty, err
	}
	if current := s.CheckCurrent(ctx); current != nil {
		return empty, current
	}
	return result, err
}

func (s *Service) lookupSubIDs(ctx context.Context, view session, name string) (subidranges.Record, error) {
	var empty subidranges.Record
	user, ownerIndex, userErr := s.userName(view, name)
	if userErr != nil && CodeOf(userErr) != NotFound {
		return empty, userErr
	}
	if userErr == nil {
		if err := directoryquery.ValidateBase(user.DN, s.scopes[ownerIndex].DNSName); err != nil {
			return empty, failure(InvalidMapping, err)
		}
	}
	inventory, err := s.collectSubIDInventory(ctx)
	if err != nil {
		return empty, err
	}
	var result subidranges.Record
	var found bool
	if userErr == nil {
		result, found, err = matchSubIDOwner(user.DN, inventory.records)
		if err != nil {
			return empty, err
		}
	}
	for _, check := range inventory.checks {
		if err := check(ctx); err != nil {
			return empty, subIDFailure(err)
		}
	}
	if err := s.CheckCurrent(ctx); err != nil {
		return empty, err
	}
	if !found {
		return empty, failure(NotFound, errors.New("owner has no provisioned subordinate ID pair in complete inventory"))
	}
	return result, nil
}

type subIDInventory struct {
	records []subidranges.Record
	checks  []func(context.Context) error
	size    int
}

func (s *Service) collectSubIDInventory(ctx context.Context) (subIDInventory, error) {
	var inventory subIDInventory
	// Validate every configured source so a qualified lookup cannot hide an
	// interval collision in another served domain.
	for _, scope := range s.scopes {
		if scope.SubIDs == nil {
			continue
		}
		if err := inventory.addScope(ctx, scope); err != nil {
			return subIDInventory{}, err
		}
	}
	records, err := subidranges.Validate(inventory.records)
	if err != nil {
		return subIDInventory{}, subIDFailure(err)
	}
	inventory.records = records
	return inventory, nil
}

func (inventory *subIDInventory) addScope(ctx context.Context, scope Scope) error {
	if scope.DatabaseCheckpoint == nil {
		return failure(Unsupported, errors.New("subordinate ID source checkpoint not configured"))
	}
	check, err := scope.DatabaseCheckpoint(ctx)
	if err != nil {
		return subIDFailure(err)
	}
	if check == nil {
		return failure(Unavailable, errors.New("subordinate ID source checkpoint unavailable"))
	}
	inventory.checks = append(inventory.checks, check)
	source, err := scope.SubIDs(ctx)
	if err != nil {
		return subIDFailure(err)
	}
	source, err = subidranges.Validate(source)
	if err != nil {
		return subIDFailure(err)
	}
	for _, record := range source {
		if err := directoryquery.ValidateBase(record.OwnerDN, scope.DNSName); err != nil {
			return failure(InvalidMapping, err)
		}
		if len(inventory.records) >= subidranges.MaxRecords || record.AccountedBytes() > subidranges.MaxBytes-inventory.size {
			return failure(TooLarge, subidranges.ErrTooLarge)
		}
		inventory.size += record.AccountedBytes()
		inventory.records = append(inventory.records, record)
	}
	return nil
}

func matchSubIDOwner(userDN string, records []subidranges.Record) (subidranges.Record, bool, error) {
	owner, err := ldap.ParseDN(userDN)
	if err != nil || len(owner.RDNs) == 0 {
		return subidranges.Record{}, false, failure(InvalidMapping, subidranges.ErrInvalid)
	}
	var result subidranges.Record
	var found bool
	for _, record := range records {
		dn, err := ldap.ParseDN(record.OwnerDN)
		if err != nil {
			return subidranges.Record{}, false, failure(InvalidMapping, err)
		}
		if owner.EqualFold(dn) {
			result, found = record, true
		}
	}
	return result, found, nil
}
