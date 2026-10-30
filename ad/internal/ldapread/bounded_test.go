package ldapread

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

type responseFixture struct {
	items   chan *ldap.Entry
	current *ldap.Entry
	err     error
}

func (r *responseFixture) Next() bool               { entry, ok := <-r.items; r.current = entry; return ok }
func (r *responseFixture) Entry() *ldap.Entry       { return r.current }
func (r *responseFixture) Referral() string         { return "" }
func (r *responseFixture) Controls() []ldap.Control { return nil }
func (r *responseFixture) Err() error               { return r.err }

type asyncFixture struct{ producerDone atomic.Bool }

func (s *asyncFixture) SearchAsync(ctx context.Context, q *ldap.SearchRequest, _ int) ldap.Response {
	response := &responseFixture{items: make(chan *ldap.Entry)}
	go func() {
		defer close(response.items)
		defer s.producerDone.Store(true)
		for _, value := range []string{"one", "two", "three"} {
			select {
			case <-ctx.Done():
				return
			case response.items <- ldap.NewEntry("CN="+value+",DC=example", map[string][]string{"cn": {value}}):
			}
		}
	}()
	return response
}

func TestBoundedSearchBudgetViolationJoinsProducer(t *testing.T) {
	source := &asyncFixture{}
	request := ldap.NewSearchRequest("DC=example", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 1, false, "(cn=*)", []string{"cn"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result, err := SearchBounded(ctx, source, request, 1024)
	if result != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultAdminLimitExceeded) || !source.producerDone.Load() {
		t.Fatal("partial/budget result or unjoined producer", result, err)
	}
}

func TestBoundedSearchCanceledContextNeverReturnsEmptySuccess(t *testing.T) {
	source := &asyncFixture{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := ldap.NewSearchRequest("DC=example", 2, 0, 1, 1, false, "(cn=*)", []string{"cn"}, nil)
	result, err := SearchBounded(ctx, source, request, 1024)
	if result != nil || !errors.Is(err, context.Canceled) || !source.producerDone.Load() {
		t.Fatal("cancellation looked like empty success", result, err)
	}
}
