package identityquery

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/otuschhoff/adbind/pkg/certmapping"
	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/ldap/v3"
)

func certificateFailure(err error) error {
	switch {
	case errors.Is(err, certmapping.ErrInvalid):
		return failure(InvalidMapping, err)
	case errors.Is(err, certmapping.ErrTooLarge):
		return failure(TooLarge, err)
	default:
		return databaseFailure(err)
	}
}

// CertificateUsers returns the POSIX accounts whose directory records contain
// an exact match for the DER certificate and whose owner DNs match those
// records. It checks all configured domains and does not validate certificate
// trust.
func (s *Service) CertificateUsers(ctx context.Context, der []byte) ([]Account, error) {
	if s == nil || ctx == nil || s.lifetime == nil {
		return nil, failure(InvalidRequest, errors.New("certificate query requires service and context"))
	}
	if err := s.CheckCurrent(ctx); err != nil {
		return nil, err
	}
	if err := certmapping.ValidateDER(der); err != nil {
		code := InvalidRequest
		if errors.Is(err, certmapping.ErrTooLarge) {
			code = TooLarge
		}
		return nil, failure(code, err)
	}
	query := bytes.Clone(der)
	for _, scope := range s.scopes {
		if scope.Certificates == nil || scope.DatabaseCheckpoint == nil {
			return nil, failure(Unsupported, errors.New("certificate provider/checkpoint required for every served domain"))
		}
	}
	return s.lookupCertificate(ctx, query)
}

type certificateMatches struct {
	query []byte
	users []Account
	total int
	size  int
}

func (s *Service) lookupCertificate(ctx context.Context, query []byte) ([]Account, error) {
	var out queryResult[[]Account]
	err := out.execute(ctx, s, func(view session) ([]Account, error) {
		return s.collectCertificateMatches(ctx, view, query)
	})
	accounts := out.value
	if err != nil && CodeOf(err) != NotFound {
		return nil, err
	}
	if current := s.CheckCurrent(ctx); current != nil {
		return nil, current
	}
	return accounts, err
}

func (s *Service) collectCertificateMatches(ctx context.Context, view session, query []byte) ([]Account, error) {
	matches := certificateMatches{query: query}
	var checks []func(context.Context) error
	for index, scope := range s.scopes {
		check, err := scope.DatabaseCheckpoint(ctx)
		if err != nil {
			return nil, certificateFailure(err)
		}
		if check == nil {
			return nil, failure(Unavailable, errors.New("certificate source checkpoint unavailable"))
		}
		checks = append(checks, check)
		records, err := readCertificateRecords(ctx, scope)
		if err != nil {
			return nil, err
		}
		if err := s.addCertificateMatches(view, index, records, &matches); err != nil {
			return nil, err
		}
	}
	for _, check := range checks {
		if err := check(ctx); err != nil {
			return nil, certificateFailure(err)
		}
	}
	if err := s.CheckCurrent(ctx); err != nil {
		return nil, err
	}
	if len(matches.users) == 0 {
		return nil, failure(NotFound, errors.New("certificate absent from complete configured user inventories"))
	}
	return matches.users, nil
}

func readCertificateRecords(ctx context.Context, scope Scope) ([]certmapping.Record, error) {
	records, err := scope.Certificates(ctx)
	if err != nil {
		return nil, certificateFailure(err)
	}
	records, err = certmapping.Validate(records)
	if err != nil {
		return nil, certificateFailure(err)
	}
	return records, nil
}

func (s *Service) addCertificateMatches(view session, index int, records []certmapping.Record, matches *certificateMatches) error {
	domain := s.scopes[index].DNSName
	for _, record := range records {
		if err := directoryquery.ValidateBase(record.OwnerDN, domain); err != nil {
			return failure(InvalidMapping, err)
		}
		if matches.total >= certmapping.MaxRecords || record.AccountedBytes() > certmapping.MaxBytes-matches.size {
			return failure(TooLarge, certmapping.ErrTooLarge)
		}
		matches.size += record.AccountedBytes()
		matches.total++
		if !slices.ContainsFunc(record.Certificates, func(value []byte) bool { return bytes.Equal(matches.query, value) }) {
			continue
		}
		if len(matches.users) >= certmapping.MaxMatches {
			return failure(TooLarge, certmapping.ErrTooLarge)
		}
		account, err := s.certificateOwner(view, index, record)
		if err != nil {
			return err
		}
		matches.users = append(matches.users, account)
	}
	return nil
}

func (s *Service) certificateOwner(view session, index int, record certmapping.Record) (Account, error) {
	domain := s.scopes[index].DNSName
	user, owner, err := s.userName(view, record.Name+"@"+domain)
	if err != nil {
		return Account{}, required(err)
	}
	actual, err := ldap.ParseDN(user.DN)
	if err != nil || len(actual.RDNs) == 0 || owner != index {
		return Account{}, failure(InvalidMapping, certmapping.ErrInvalid)
	}
	expected, err := ldap.ParseDN(record.OwnerDN)
	if err != nil || !actual.EqualFold(expected) {
		return Account{}, failure(InvalidMapping, errors.New("certificate owner differs from canonical user DN"))
	}
	return Account{Name: user.Username, SID: user.SID, Domain: domain, Kind: User}, nil
}
