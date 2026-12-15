package ldapread

import (
	"context"
	"errors"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func TestPagingWireSizeRange(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("int cannot exceed the paging wire range")
	}
	size := int64(math.MaxUint32)
	request := &ldap.SearchRequest{Scope: ldap.ScopeWholeSubtree}
	calls := 0
	search := func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		calls++
		control, ok := request.Controls[0].(*ldap.ControlPaging)
		if !ok || control.PagingSize != math.MaxUint32 {
			t.Fatalf("wrong wire page size: %v", request.Controls)
		}
		return &ldap.SearchResult{}, nil
	}
	if rows, err := Paging(t.Context(), search, request, PagingOptions{PageSize: int(size)}); err != nil || len(rows) != 0 || calls != 1 {
		t.Fatalf("maximum wire size: rows=%v err=%v calls=%d", rows, err, calls)
	}
	if rows, err := Paging(t.Context(), search, request, PagingOptions{PageSize: int(size + 1)}); err == nil || rows != nil || calls != 1 {
		t.Fatalf("wire size overflow: rows=%v err=%v calls=%d", rows, err, calls)
	}
}

func TestPagingNilReceiptsRejectedWithoutPartialRows(t *testing.T) {
	for _, strict := range []bool{false, true} {
		for _, control := range []ldap.Control{nil, (*ldap.ControlPaging)(nil)} {
			calls := 0
			rows, err := Paging(t.Context(), func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", nil)}, Controls: []ldap.Control{control}}, nil
			}, &ldap.SearchRequest{Scope: ldap.ScopeWholeSubtree}, PagingOptions{
				PageSize: 1, MaxEntries: 1, MaxBytes: 1024, Strict: strict,
			})
			if !errors.Is(err, ErrMalformed) || rows != nil || calls != 1 {
				t.Fatalf("strict=%t control=%T: rows=%v err=%v calls=%d", strict, control, rows, err, calls)
			}
		}
	}
}

func TestStrictBaseObjectValidationAndRequestOwnership(t *testing.T) {
	for _, scenario := range []string{"empty", "one", "nil-result", "nil-entry", "nil-attribute", "multiple", "referrals", "bytes", "progress"} {
		t.Run(scenario, func(t *testing.T) {
			control := ldap.NewControlPaging(9)
			control.SetCookie([]byte("caller"))
			request := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 9, 0, false, "(objectClass=*)",
				[]string{"defaultNamingContext"}, []ldap.Control{control})
			expected := *request
			expectedControl := ldap.NewControlPaging(9)
			expectedControl.SetCookie([]byte("caller"))
			expected.Controls = []ldap.Control{expectedControl}
			calls := 0
			rows, err := Paging(t.Context(), func(_ context.Context, actual *ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				if actual == request || actual.SizeLimit != 2 || len(actual.Controls) != 0 {
					t.Error("base read did not use a bounded private unpaged request")
				}
				result := &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", nil)}}
				switch scenario {
				case "empty":
					result.Entries = nil
				case "nil-result":
					return nil, nil
				case "nil-entry":
					result.Entries[0] = nil
				case "nil-attribute":
					result.Entries[0].Attributes = []*ldap.EntryAttribute{nil}
				case "multiple":
					result.Entries = append(result.Entries, ldap.NewEntry("", nil))
				case "referrals":
					result.Referrals = []string{"ldap://foreign.example.test"}
				case "bytes":
					result.Entries[0].DN = string(make([]byte, 1024))
				case "progress":
					page := ldap.NewControlPaging(1)
					page.SetCookie([]byte("next"))
					result.Controls = []ldap.Control{page}
				}
				return result, nil
			}, request, PagingOptions{PageSize: 9, MaxEntries: 9, MaxBytes: 1024, Strict: true})
			if calls != 1 || !reflect.DeepEqual(*request, expected) {
				t.Fatal("base search repeated or changed caller state", calls, request)
			}
			if scenario == "empty" || scenario == "one" {
				if err != nil || len(rows) > 1 {
					t.Fatal("complete base search rejected", rows, err)
				}
			} else if err == nil || rows != nil {
				t.Fatal("invalid base read returned partial success", rows, err)
			}
			switch scenario {
			case "nil-result", "nil-entry", "nil-attribute", "multiple", "progress":
				if !errors.Is(err, ErrMalformed) {
					t.Fatal("malformed base result classification lost", err)
				}
			case "bytes":
				if !ldap.IsErrorWithCode(err, ldap.LDAPResultAdminLimitExceeded) {
					t.Fatal("base byte budget lost", err)
				}
			}
		})
	}
}

func TestNonStrictBasePagingRemainsExplicit(t *testing.T) {
	request := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil)
	_, err := Paging(t.Context(), func(_ context.Context, actual *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if len(actual.Controls) != 1 || actual.Controls[0].GetControlType() != ldap.ControlTypePaging || actual.SizeLimit != 0 {
			t.Error("legacy explicit paging behavior changed")
		}
		return &ldap.SearchResult{}, nil
	}, request, PagingOptions{PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
}

func TestStrictBaseObjectExactByteBudget(t *testing.T) {
	for _, size := range []int{1024, 1025} {
		rows, err := Paging(t.Context(), func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(strings.Repeat("x", size-128), nil)}}, nil
		}, ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil),
			PagingOptions{PageSize: 1, MaxEntries: 1, MaxBytes: 1024, Strict: true})
		if size == 1024 {
			if err != nil || len(rows) != 1 {
				t.Fatal("exact base byte budget rejected", err)
			}
		} else if rows != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultAdminLimitExceeded) {
			t.Fatal("base byte overflow accepted or misclassified", rows, err)
		}
	}
}
