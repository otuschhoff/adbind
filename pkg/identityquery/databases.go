package identityquery

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/nssdb"
)

// DatabaseKind identifies a directory-backed NSS database and its session cursor.
type DatabaseKind uint8

// Supported NSS database kinds.
const (
	ServicesDatabase DatabaseKind = iota
	HostsDatabase
	NetworksDatabase
)

func databaseFailure(err error) error {
	switch {
	case errors.Is(err, directoryquery.ErrSchema):
		return failure(Unsupported, err)
	case errors.Is(err, directoryquery.ErrUnstable):
		return failure(Busy, err)
	case errors.Is(err, nssdb.ErrTooLarge):
		return failure(TooLarge, err)
	case errors.Is(err, nssdb.ErrInvalid):
		return failure(InvalidMapping, err)
	case CodeOf(err) == NotFound || CodeOf(err) == EnumerationEnd:
		return failure(Unavailable, err)
	default:
		return classified(err)
	}
}

func (s *Service) databaseScopes(ctx context.Context, name string) (string, []int, error) {
	if ctx == nil || s == nil || s.lifetime == nil {
		return "", nil, failure(InvalidRequest, errors.New("database query requires a service and context"))
	}
	if err := ctx.Err(); err != nil {
		return "", nil, classified(err)
	}
	if s.lifetime.Err() != nil {
		return "", nil, failure(Busy, errors.New("database query generation retired"))
	}
	if name != "" {
		parsedName, indexes, err := s.parseName(name)
		if err != nil {
			return "", nil, err
		}
		if !nssdb.ValidName(parsedName) {
			return "", nil, failure(InvalidRequest, nssdb.ErrInvalid)
		}
		return parsedName, indexes, nil
	}
	indexes := make([]int, len(s.scopes))
	for i := range indexes {
		indexes[i] = i
	}
	return "", indexes, nil
}

func databaseRecords[T any](ctx context.Context, s *Service, indexes []int, provider func(Scope) func(context.Context) ([]T, error), validate func([]T) ([]T, error)) ([]T, error) {
	for _, index := range indexes {
		if provider(s.scopes[index]) == nil {
			return nil, failure(Unsupported, errors.New("database provider not configured for every requested domain"))
		}
	}
	var result []T
	for _, index := range indexes {
		records, err := provider(s.scopes[index])(ctx)
		if err != nil {
			return nil, databaseFailure(err)
		}
		records, err = validate(records)
		if err != nil {
			return nil, databaseFailure(err)
		}
		if len(records) > nssdb.MaxRecords-len(result) {
			return nil, failure(TooLarge, nssdb.ErrTooLarge)
		}
		result = append(result, records...)
	}
	records, err := validate(result)
	if errors.Is(err, nssdb.ErrInvalid) && len(indexes) > 1 {
		return nil, failure(Ambiguous, err)
	}
	if err != nil {
		return nil, databaseFailure(err)
	}
	if err := ctx.Err(); err != nil {
		return nil, classified(err)
	}
	if s.lifetime.Err() != nil {
		return nil, failure(Busy, errors.New("database generation retired during query"))
	}
	return records, nil
}

func serviceProvider(scope Scope) func(context.Context) ([]nssdb.Service, error) {
	return scope.Services
}
func hostProvider(scope Scope) func(context.Context) ([]nssdb.Host, error) { return scope.Hosts }
func networkProvider(scope Scope) func(context.Context) ([]nssdb.Network, error) {
	return scope.Networks
}

func matchesName(name, canonical string, aliases []string) bool {
	if strings.EqualFold(name, canonical) {
		return true
	}
	for _, alias := range aliases {
		if strings.EqualFold(name, alias) {
			return true
		}
	}
	return false
}

// ServiceByName returns the first service matching a name or alias in the selected
// domains, ignoring case. An empty protocol matches any protocol.
func (s *Service) ServiceByName(ctx context.Context, name, protocol string) (nssdb.Service, error) {
	name, indexes, err := s.databaseScopes(ctx, name)
	if err != nil {
		return nssdb.Service{}, err
	}
	if name == "" {
		return nssdb.Service{}, failure(InvalidRequest, nssdb.ErrInvalid)
	}
	return s.findService(ctx, indexes, func(record nssdb.Service) bool { return matchesName(name, record.Name, record.Aliases) }, protocol)
}

// ServiceByPort returns the first service matching port across all configured
// domains. Protocol matching ignores case; an empty protocol matches any.
func (s *Service) ServiceByPort(ctx context.Context, port uint16, protocol string) (nssdb.Service, error) {
	_, indexes, err := s.databaseScopes(ctx, "")
	if err != nil {
		return nssdb.Service{}, err
	}
	return s.findService(ctx, indexes, func(record nssdb.Service) bool { return record.Port == port }, protocol)
}

func (s *Service) findService(ctx context.Context, indexes []int, match func(nssdb.Service) bool, protocol string) (nssdb.Service, error) {
	if protocol != "" && !nssdb.ValidName(protocol) {
		return nssdb.Service{}, failure(InvalidRequest, nssdb.ErrInvalid)
	}
	records, err := databaseRecords(ctx, s, indexes, serviceProvider, nssdb.ValidateServices)
	if err != nil {
		return nssdb.Service{}, err
	}
	for _, record := range records {
		if match(record) && (protocol == "" || strings.EqualFold(protocol, record.Protocol)) {
			return record, nil
		}
	}
	return nssdb.Service{}, failure(NotFound, errors.New("service absent from complete database"))
}

// HostByName looks up a host by canonical name or alias, ignoring case.
// A domain qualifier limits the search to that domain.
func (s *Service) HostByName(ctx context.Context, name string) (nssdb.Host, error) {
	name, indexes, err := s.databaseScopes(ctx, name)
	if err != nil {
		return nssdb.Host{}, err
	}
	if name == "" {
		return nssdb.Host{}, failure(InvalidRequest, nssdb.ErrInvalid)
	}
	return s.findHost(ctx, indexes, func(record nssdb.Host) bool { return matchesName(name, record.Name, record.Aliases) })
}

// HostByAddress searches all configured domains for an exact address match.
// It rejects invalid addresses and addresses with a zone.
func (s *Service) HostByAddress(ctx context.Context, address netip.Addr) (nssdb.Host, error) {
	_, indexes, err := s.databaseScopes(ctx, "")
	if err != nil {
		return nssdb.Host{}, err
	}
	if !address.IsValid() || address.Zone() != "" {
		return nssdb.Host{}, failure(InvalidRequest, nssdb.ErrInvalid)
	}
	return s.findHost(ctx, indexes, func(record nssdb.Host) bool {
		for _, candidate := range record.Addresses {
			if candidate == address {
				return true
			}
		}
		return false
	})
}

func (s *Service) findHost(ctx context.Context, indexes []int, match func(nssdb.Host) bool) (nssdb.Host, error) {
	records, err := databaseRecords(ctx, s, indexes, hostProvider, nssdb.ValidateHosts)
	if err != nil {
		return nssdb.Host{}, err
	}
	for _, record := range records {
		if match(record) {
			return record, nil
		}
	}
	return nssdb.Host{}, failure(NotFound, errors.New("host absent from complete directory database"))
}

// NetworkByName looks up a network by canonical name or alias, ignoring case.
// A domain qualifier limits the search to that domain.
func (s *Service) NetworkByName(ctx context.Context, name string) (nssdb.Network, error) {
	name, indexes, err := s.databaseScopes(ctx, name)
	if err != nil {
		return nssdb.Network{}, err
	}
	if name == "" {
		return nssdb.Network{}, failure(InvalidRequest, nssdb.ErrInvalid)
	}
	return s.findNetwork(ctx, indexes, func(record nssdb.Network) bool { return matchesName(name, record.Name, record.Aliases) })
}

// NetworkByAddress searches all configured domains for an exact IPv4 network
// address match, not for a network containing the address.
func (s *Service) NetworkByAddress(ctx context.Context, address netip.Addr) (nssdb.Network, error) {
	_, indexes, err := s.databaseScopes(ctx, "")
	if err != nil {
		return nssdb.Network{}, err
	}
	if !address.Is4() {
		return nssdb.Network{}, failure(InvalidRequest, nssdb.ErrInvalid)
	}
	return s.findNetwork(ctx, indexes, func(record nssdb.Network) bool { return record.Address == address })
}

func (s *Service) findNetwork(ctx context.Context, indexes []int, match func(nssdb.Network) bool) (nssdb.Network, error) {
	records, err := databaseRecords(ctx, s, indexes, networkProvider, nssdb.ValidateNetworks)
	if err != nil {
		return nssdb.Network{}, err
	}
	for _, record := range records {
		if match(record) {
			return record, nil
		}
	}
	return nssdb.Network{}, failure(NotFound, errors.New("network absent from complete directory database"))
}

// DatabaseEncoder supplies record encoders for NSS enumeration. Only the
// callback for the requested database is required and used.
type DatabaseEncoder struct {
	Service func(nssdb.Service) ([]byte, error)
	Host    func(nssdb.Host) ([]byte, error)
	Network func(nssdb.Network) ([]byte, error)
}

// EnumerateDatabase reuses detached, expiring enumeration leases without opening
// the POSIX backend or coupling directory freshness to identity-cache writes.
func (s *Service) EnumerateDatabase(ctx context.Context, kind DatabaseKind, encoder DatabaseEncoder) (*Enumeration, error) {
	_, indexes, err := s.databaseScopes(ctx, "")
	if err != nil {
		return nil, err
	}
	if !validDatabaseEncoder(kind, encoder) {
		return nil, failure(InvalidRequest, nssdb.ErrInvalid)
	}
	checks, err := s.databaseCheckpoints(ctx, indexes, kind)
	if err != nil {
		return nil, err
	}
	var records []EnumerationRecord
	size := 0
	add := func(data []byte, err error) error {
		if err != nil {
			return err
		}
		n := len(data) + enumerationRecordOverhead
		if n > EnumerationMaxBytes-size || len(records) >= EnumerationMaxRecords {
			return failure(TooLarge, nssdb.ErrTooLarge)
		}
		size += n
		records = append(records, EnumerationRecord{Data: bytes.Clone(data)})
		return nil
	}
	if err := s.encodeDatabaseRecords(ctx, indexes, kind, encoder, add); err != nil {
		return nil, err
	}
	for _, check := range checks {
		if err := check(ctx); err != nil {
			return nil, databaseFailure(err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, classified(err)
	}
	if s.lifetime.Err() != nil {
		return nil, failure(Busy, errors.New("database generation retired before snapshot publication"))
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

func validDatabaseEncoder(kind DatabaseKind, encoder DatabaseEncoder) bool {
	switch kind {
	case ServicesDatabase:
		return encoder.Service != nil
	case HostsDatabase:
		return encoder.Host != nil
	case NetworksDatabase:
		return encoder.Network != nil
	default:
		return false
	}
}

func (s *Service) databaseCheckpoints(ctx context.Context, indexes []int, kind DatabaseKind) ([]func(context.Context) error, error) {
	var checks []func(context.Context) error
	for _, index := range indexes {
		scope := s.scopes[index]
		if kind == ServicesDatabase && scope.Services == nil || kind == HostsDatabase && scope.Hosts == nil || kind == NetworksDatabase && scope.Networks == nil {
			return nil, failure(Unsupported, errors.New("database provider not configured for every requested domain"))
		}
		checkpoint := s.scopes[index].DatabaseCheckpoint
		if checkpoint == nil {
			return nil, failure(Unsupported, errors.New("directory database checkpoint unavailable"))
		}
		check, err := checkpoint(ctx)
		if err != nil {
			return nil, databaseFailure(err)
		}
		if check == nil {
			return nil, failure(Unavailable, errors.New("directory database checkpoint missing"))
		}
		checks = append(checks, check)
	}
	return checks, nil
}

func (s *Service) encodeDatabaseRecords(
	ctx context.Context,
	indexes []int,
	kind DatabaseKind,
	encoder DatabaseEncoder,
	add func([]byte, error) error,
) error {
	switch kind {
	case ServicesDatabase:
		entries, err := databaseRecords(ctx, s, indexes, serviceProvider, nssdb.ValidateServices)
		if err != nil {
			return err
		}
		return encodeDatabaseEntries(entries, encoder.Service, add)
	case HostsDatabase:
		entries, err := databaseRecords(ctx, s, indexes, hostProvider, nssdb.ValidateHosts)
		if err != nil {
			return err
		}
		return encodeDatabaseEntries(entries, encoder.Host, add)
	case NetworksDatabase:
		entries, err := databaseRecords(ctx, s, indexes, networkProvider, nssdb.ValidateNetworks)
		if err != nil {
			return err
		}
		return encodeDatabaseEntries(entries, encoder.Network, add)
	default:
		return failure(InvalidRequest, nssdb.ErrInvalid)
	}
}

func encodeDatabaseEntries[T any](entries []T, encode func(T) ([]byte, error), add func([]byte, error) error) error {
	for _, entry := range entries {
		if err := add(encode(entry)); err != nil {
			return err
		}
	}
	return nil
}
