package automount

import (
	"context"
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/automountmap"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/ldap/v3"
)

// QuerySession is a protected session that can enforce a response byte cap
// on each LDAP search used for query projection.
type QuerySession interface {
	Session
	SearchBounded(context.Context, *ldap.SearchRequest, int) (*ldap.SearchResult, error)
}

type boundedQuerySession struct{ QuerySession }

func (s boundedQuerySession) Search(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return s.SearchBounded(ctx, request, automountmap.MaxBytes)
}

// QueryReader shares the complete protected source decoder, never its compiler,
// removal evidence, synchronization worker or host publication machinery.
type QueryReader struct {
	reader *Reader
	domain string
}

// QuerySourceMaxBytes bounds the decoded source data before query projection.
const QuerySourceMaxBytes = 2 << 20

// NewQueryReader configures bounded reads for the enabled query provider.
// It requires a protected session provider and does not set up synchronization.
func NewQueryReader(cfg *config.Config, borrow func(context.Context) (QuerySession, error)) (*QueryReader, error) {
	if cfg == nil || borrow == nil {
		return nil, errors.New("automount query requires configuration and protected source")
	}
	policy, err := cfg.EffectiveQueryAutomount()
	if err != nil {
		return nil, fmt.Errorf("resolve automount query policy: %w", err)
	}
	if !policy.Enabled {
		return nil, errors.New("automount query provider is disabled")
	}
	r := &Reader{
		policy:   config.EffectiveAutomountSync{BaseDN: policy.BaseDN, Schema: policy.Schema, MasterMap: policy.MasterMap},
		pageSize: directoryquery.PageSize, maxObjects: automountmap.MaxObjects, maxBytes: QuerySourceMaxBytes,
	}
	r.borrow = func(ctx context.Context) (Session, error) {
		session, err := borrow(ctx)
		if err != nil {
			if session != nil {
				session.Close()
			}
			return nil, err
		}
		if session == nil {
			return nil, ErrSession
		}
		return boundedQuerySession{session}, nil
	}
	return &QueryReader{reader: r, domain: cfg.Domain.DNSDomain}, nil
}

func (r *QueryReader) Read(ctx context.Context) ([]automountmap.Map, error) {
	snapshot, err := r.reader.Read(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]automountmap.Map, 0, len(snapshot.Maps))
	for _, m := range snapshot.Maps {
		if err := directoryquery.ValidateBase(m.DN, r.domain); err != nil {
			return nil, errors.Join(ErrScope, err)
		}
		projection := automountmap.Map{Name: m.Name, Entries: make([]automountmap.Entry, 0, len(m.Entries))}
		for _, entry := range m.Entries {
			if err := directoryquery.ValidateBase(entry.DN, r.domain); err != nil {
				return nil, errors.Join(ErrScope, err)
			}
			projection.Entries = append(projection.Entries, automountmap.Entry{Key: entry.Key, Information: entry.Information})
		}
		result = append(result, projection)
	}
	maps, validationErr := automountmap.Validate(result)
	if validationErr != nil {
		return maps, fmt.Errorf("validate projected automount maps: %w", validationErr)
	}
	return maps, nil
}
