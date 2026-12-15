package ldapquery

import (
	"strings"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func TestCompleteInventoryCapsRequestedPageAllocation(t *testing.T) {
	q := NewQueryExecutor(nil, identitySearcher(func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		page, ok := ldap.FindControl(request.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if !ok || page.PagingSize != 2 {
			t.Fatalf("unbounded page size: %v", request.Controls)
		}
		return &ldap.SearchResult{}, nil
	}), "DC=test", 1<<30).WithInventoryBounds(2, 1000)
	if _, err := q.SearchWithPaging(ldap.NewSearchRequest("DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil)); err != nil {
		t.Fatal(err)
	}
}

func TestCompleteInventoryBoundsAndPartialPages(t *testing.T) {
	for _, scenario := range []string{"empty", "records", "bytes", "referral", "second-page-error", "two-pages"} {
		t.Run(scenario, func(t *testing.T) {
			calls := 0
			q := NewQueryExecutor(nil, identitySearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				entry := ldap.NewEntry("CN=alice,DC=test", map[string][]string{"sAMAccountName": {"alice"}})
				result := &ldap.SearchResult{Entries: []*ldap.Entry{entry}}
				page := ldap.NewControlPaging(1)
				switch scenario {
				case "empty":
					result.Entries = nil
				case "records":
					result.Entries = append(result.Entries, entry, entry)
				case "bytes":
					result.Entries = []*ldap.Entry{ldap.NewEntry("DC=test", map[string][]string{"data": {strings.Repeat("x", 1001)}})}
				case "referral":
					result.Referrals = []string{"ldap://foreign.test"}
				case "second-page-error":
					if calls == 2 {
						return result, ldap.NewError(ldap.LDAPResultSizeLimitExceeded, nil)
					}

					page.SetCookie([]byte("next"))
				case "two-pages":
					if calls == 1 {
						page.SetCookie([]byte("next"))
					}
				}
				result.Controls = []ldap.Control{page}
				return result, nil
			}), "DC=test", 1).WithInventoryBounds(2, 1000)
			rows, err := q.SearchWithPaging(ldap.NewSearchRequest("DC=test", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil))
			if scenario == "empty" || scenario == "two-pages" {
				if err != nil || scenario == "two-pages" && len(rows) != 2 {
					t.Fatal(rows, err)
				}
			} else if rows != nil || err == nil {
				t.Fatal("partial inventory succeeded", rows, err)
			}
			if (scenario == "records" || scenario == "bytes") && !ldap.IsErrorWithCode(err, ldap.LDAPResultAdminLimitExceeded) {
				t.Fatal("bound lost", err)
			}
		})
	}
}
