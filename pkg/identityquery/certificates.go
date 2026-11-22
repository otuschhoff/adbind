package identityquery

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/certmapping"
	"github.com/otuschhoff/adbind/pkg/directoryquery"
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
	accounts, err := execute(ctx, s, func(view session) ([]Account, error) {
		total := 0
		var matches []Account
		var checks []func(context.Context) error
		size := 0
		for index, scope := range s.scopes {
			check, err := scope.DatabaseCheckpoint(ctx)
			if err != nil {
				return nil, certificateFailure(err)
			}
			if check == nil {
				return nil, failure(Unavailable, errors.New("certificate source checkpoint unavailable"))
			}
			checks = append(checks, check)
			records, err := scope.Certificates(ctx)
			if err != nil {
				return nil, certificateFailure(err)
			}
			records, err = certmapping.Validate(records)
			if err != nil {
				return nil, certificateFailure(err)
			}
			for _, record := range records {
				if err := directoryquery.ValidateBase(record.OwnerDN, scope.DNSName); err != nil {
					return nil, failure(InvalidMapping, err)
				}
				if total >= certmapping.MaxRecords || record.AccountedBytes() > certmapping.MaxBytes-size {
					return nil, failure(TooLarge, certmapping.ErrTooLarge)
				}
				size += record.AccountedBytes()
				total++
				if !slices.ContainsFunc(record.Certificates, func(value []byte) bool { return bytes.Equal(query, value) }) {
					continue
				}
				if len(matches) >= certmapping.MaxMatches {
					return nil, failure(TooLarge, certmapping.ErrTooLarge)
				}
				user, owner, err := s.userName(view, record.Name+"@"+scope.DNSName)
				if err != nil {
					return nil, required(err)
				}
				actual, err := ldap.ParseDN(user.DN)
				if err != nil || len(actual.RDNs) == 0 || owner != index {
					return nil, failure(InvalidMapping, certmapping.ErrInvalid)
				}
				expected, err := ldap.ParseDN(record.OwnerDN)
				if err != nil || !actual.EqualFold(expected) {
					return nil, failure(InvalidMapping, errors.New("certificate owner differs from canonical user DN"))
				}
				matches = append(matches, Account{Name: user.Username, SID: user.SID, Domain: scope.DNSName, Kind: User})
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
		if len(matches) == 0 {
			return nil, failure(NotFound, errors.New("certificate absent from complete configured user inventories"))
		}
		return matches, nil
	})
	if err != nil && CodeOf(err) != NotFound {
		return nil, err
	}
	if current := s.CheckCurrent(ctx); current != nil {
		return nil, current
	}
	return accounts, err
}
