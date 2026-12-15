package ldapquery

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

func TestPagingPreservesCallerRequestAndControls(t *testing.T) {
	other := ldap.NewControlString("1.2.840.113556.1.4.417", true, "")
	callerPage := ldap.NewControlPaging(99)
	callerPage.SetCookie([]byte("caller"))
	request := ldap.NewSearchRequest("DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"cn"}, []ldap.Control{other, callerPage})
	original := *request
	original.Controls = append([]ldap.Control(nil), request.Controls...)
	calls := 0
	query := NewQueryExecutor(nil, identitySearcher(func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
		calls++
		if r == request || len(r.Controls) != 2 || r.Controls[0] != other {
			t.Errorf("paging replaced caller-owned request/controls: %+v", r.Controls)
		}
		page, ok := ldap.FindControl(r.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if !ok || page == callerPage || page.PagingSize != 2 {
			t.Fatalf("invalid owned paging control: %+v", page)
		}
		wantCookie := ""
		if calls == 2 {
			wantCookie = "next"
		}
		if string(page.Cookie) != wantCookie {
			t.Errorf("cookie = %q, want %q", page.Cookie, wantCookie)
		}
		responsePage := ldap.NewControlPaging(2)
		if calls == 1 {
			responsePage.SetCookie([]byte("next"))
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=entry", nil)}, Controls: []ldap.Control{responsePage}}, nil
	}), "DC=test", 2)
	entries, err := query.SearchWithPaging(request)
	if err != nil || len(entries) != 2 || calls != 2 {
		t.Fatalf("paging = %+v %v, calls=%d", entries, err, calls)
	}
	if !reflect.DeepEqual(*request, original) || string(callerPage.Cookie) != "caller" || callerPage.PagingSize != 99 {
		t.Fatal("paging mutated the caller's request")
	}
}

func TestPagingFailureAndCancellationNeverReturnPartialResults(t *testing.T) {
	for _, pageSize := range []int{0, 2} {
		for _, scenario := range []string{"pre-cancel", "last-page-cancel", "transport", "nil-result", "nil-entry", "bad-control", "nil-page", "second-page"} {
			if pageSize == 0 && (scenario == "second-page" || scenario == "bad-control" || scenario == "nil-page") {
				continue
			}
			t.Run(fmt.Sprintf("%s/page=%d", scenario, pageSize), func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				cause := errors.New("synthetic page failure")
				want := cause
				calls := 0
				query := NewQueryExecutor(nil, identitySearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
					calls++
					result := &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=partial", nil)}}
					switch scenario {
					case "pre-cancel":
						t.Error("cancelled paging performed a search")
					case "last-page-cancel":
						cancel()
					case "transport":
						return result, cause
					case "nil-result":
						return nil, nil
					case "nil-entry":
						result.Entries = append(result.Entries, nil)
					case "bad-control":
						result.Controls = []ldap.Control{ldap.NewControlString(ldap.ControlTypePaging, false, "invalid")}
					case "nil-page":
						var page *ldap.ControlPaging
						result.Controls = []ldap.Control{page}
					case "second-page":
						if calls == 2 {
							return result, cause
						}
						page := ldap.NewControlPaging(2)
						page.SetCookie([]byte("next"))
						result.Controls = []ldap.Control{page}
					}
					return result, nil
				}), "DC=test", pageSize).WithContext(ctx)
				switch scenario {
				case "pre-cancel":
					cancel()
					want = context.Canceled
				case "last-page-cancel":
					want = context.Canceled
				case "nil-result", "nil-entry", "bad-control", "nil-page":
					want = ldapattr.ErrInvalidMapping
				}
				request := ldap.NewSearchRequest("DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil)
				if entries, err := query.SearchWithPaging(request); entries != nil || !errors.Is(err, want) {
					t.Fatalf("partial/false success: entries=%+v err=%v want=%v", entries, err, want)
				}
				if scenario == "second-page" && calls != 2 {
					t.Fatalf("did not reach the failing second page: %d", calls)
				}
			})
		}
	}
}

func TestPagingRequestCanBeSharedAcrossCalls(t *testing.T) {
	request := ldap.NewSearchRequest("DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil)
	query := NewQueryExecutor(nil, identitySearcher(func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if len(r.Controls) != 1 {
			t.Errorf("paging control count = %d", len(r.Controls))
		}
		return &ldap.SearchResult{}, nil
	}), "DC=test", 2)
	for range 8 {
		t.Run("reader", func(t *testing.T) {
			t.Parallel()
			if _, err := query.SearchWithPaging(request); err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(func() {
		if len(request.Controls) != 0 {
			t.Error("shared request mutated")
		}
	})
}

func TestPagingRejectsNilRequest(t *testing.T) {
	query := NewQueryExecutor(nil, identitySearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		t.Fatal("nil request searched")
		return nil, nil
	}), "DC=test", 2)
	if entries, err := query.SearchWithPaging(nil); entries != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("nil request accepted: %+v %v", entries, err)
	}
}

func TestPagingRejectsNilCallerControl(t *testing.T) {
	query := NewQueryExecutor(nil, identitySearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		t.Fatal("nil control reached transport")
		return nil, nil
	}), "DC=test", 2)
	request := ldap.NewSearchRequest("DC=test", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, []ldap.Control{nil})
	if entries, err := query.SearchWithPaging(request); entries != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("nil control accepted: %+v %v", entries, err)
	}
}
