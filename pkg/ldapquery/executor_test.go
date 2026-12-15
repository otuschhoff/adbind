package ldapquery

import (
	"context"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/ldap/v3"
)

type contextProbeSearcher struct{ ctx context.Context }

func (searcher *contextProbeSearcher) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return searcher.SearchContext(context.Background(), request)
}

func (searcher *contextProbeSearcher) SearchContext(ctx context.Context, _ *ldap.SearchRequest) (*ldap.SearchResult, error) {
	searcher.ctx = ctx
	return &ldap.SearchResult{}, nil
}

func TestPagingShortensAnAlreadyScopedBudget(t *testing.T) {
	searcher := &contextProbeSearcher{}
	query := NewQueryExecutor(nil, searcher, "", 0).WithContext(context.Background())
	request := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil)
	if _, err := query.SearchWithPaging(request); err != nil {
		t.Fatal(err)
	}
	deadline, ok := searcher.ctx.Deadline()
	if !ok || time.Until(deadline) > ldaputil.OperationTimeout {
		t.Fatal("paging did not apply its total budget")
	}
}

func TestNestedContextUsesLatestDeadline(t *testing.T) {
	searcher := &contextProbeSearcher{}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	query := NewQueryExecutor(nil, searcher, "", 0).WithContext(context.Background()).WithContext(ctx)
	request := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil)
	if _, err := query.SearchWithPaging(request); err != nil {
		t.Fatal(err)
	}
	want, _ := ctx.Deadline()
	got, ok := searcher.ctx.Deadline()
	if !ok || !got.Equal(want) {
		t.Fatal("nested scope discarded the caller deadline")
	}
}
