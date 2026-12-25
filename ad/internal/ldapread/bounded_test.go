package ldapread

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/ldap/v3"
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

//nolint:ireturn // The fixture implements AsyncSearcher.
func (s *asyncFixture) SearchAsync(ctx context.Context, _ *ldap.SearchRequest, _ int) ldap.Response {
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

type referenceResponse struct {
	index     int
	count     int
	final     error
	alternate bool
}

func (response *referenceResponse) Next() bool {
	response.index++
	return response.index <= response.count
}

func (response *referenceResponse) Entry() *ldap.Entry {
	if response.alternate && response.index == 2 {
		return ldap.NewEntry("CN=local,DC=example", map[string][]string{"cn": {"local"}})
	}
	return nil
}

func (response *referenceResponse) Referral() string {
	if response.Entry() != nil {
		return ""
	}
	return "ldap://other.invalid/DC=other"
}
func (response *referenceResponse) Controls() []ldap.Control { return nil }
func (response *referenceResponse) Err() error               { return response.final }

type referenceSearcher struct{ response *referenceResponse }

//nolint:ireturn // The fixture implements AsyncSearcher.
func (searcher referenceSearcher) SearchAsync(context.Context, *ldap.SearchRequest, int) ldap.Response {
	return searcher.response
}

func TestBoundedSearchReferencesRequireExplicitNoFollowPolicy(t *testing.T) {
	request := ldap.NewSearchRequest("DC=example", 2, 0, 0, 0, false, "(cn=*)", []string{"cn"}, nil)
	for _, ignore := range []bool{false, true} {
		profile := DefaultProfile()
		profile.IgnoreSearchReferences = ignore
		response := &referenceResponse{count: 3, alternate: true}
		rows, err := SearchBoundedWithProfileObserved(context.Background(), referenceSearcher{response}, request, profile, nil, nil)
		if ignore {
			if err != nil || len(rows.Entries) != 1 || len(rows.Referrals) != 0 {
				t.Fatal("explicit no-follow policy lost local rows or retained referral URLs", rows, err)
			}
		} else if !errors.Is(err, ErrReferralRejected) || rows != nil {
			t.Fatal("default profile stopped rejecting references", rows, err)
		}
		if response.index <= response.count {
			t.Fatal("search response producer was not drained")
		}
	}
}

func TestBoundedSearchNoFollowStillRejectsFinalErrorsAndReferenceFloods(t *testing.T) {
	request := ldap.NewSearchRequest("DC=example", 2, 0, 0, 0, false, "(cn=*)", []string{"cn"}, nil)
	for _, code := range []uint16{ldap.LDAPResultReferral, ldap.LDAPResultInsufficientAccessRights} {
		profile := DefaultProfile()
		profile.IgnoreSearchReferences = true
		response := &referenceResponse{count: 3, alternate: true, final: ldap.NewError(code, errors.New("final server error"))}
		rows, err := SearchBoundedWithProfileObserved(context.Background(), referenceSearcher{response}, request, profile, nil, nil)
		if rows != nil || !ldap.IsErrorWithCode(err, code) {
			t.Fatal("no-follow policy hid a final server error", rows, err)
		}
	}
	profile := DefaultProfile()
	profile.IgnoreSearchReferences, profile.MaxEntries = true, 2
	for _, count := range []int{2, 3} {
		response := &referenceResponse{count: count}
		rows, err := SearchBoundedWithProfileObserved(context.Background(), referenceSearcher{response}, request, profile, nil, nil)
		if count == 2 {
			if err != nil || len(rows.Entries) != 0 {
				t.Fatal("reference threshold is off by one", rows, err)
			}
		} else if rows != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultAdminLimitExceeded) {
			t.Fatal("unbounded references or partial result", rows, err)
		}
	}
}

func TestSearchBoundedNilContextAndConnGuards(t *testing.T) {
	request := ldap.NewSearchRequest("DC=example", 2, 0, 0, 0, false, "(cn=*)", []string{"cn"}, nil)
	var nilCtx context.Context
	if _, err := SearchBounded(nilCtx, referenceSearcher{&referenceResponse{}}, request, 1024); err == nil {
		t.Fatal("expected error for nil context")
	}
	if _, err := SearchBounded(t.Context(), nil, request, 1024); err == nil {
		t.Fatal("expected error for nil connection")
	}
}
