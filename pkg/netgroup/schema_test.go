package netgroup

import (
	"errors"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func schemaEntries() *ldap.SearchResult {
	const base = "CN=Schema,CN=Configuration,DC=example,DC=test"
	return &ldap.SearchResult{Entries: []*ldap.Entry{
		ldap.NewEntry("CN=nisNetgroup,"+base, map[string][]string{
			"objectClass": {"classSchema"}, "lDAPDisplayName": {"nisNetgroup"}, "governsID": {"1.3.6.1.1.1.2.8"},
		}),
		ldap.NewEntry("CN=nisNetgroupTriple,"+base, map[string][]string{
			"objectClass": {"attributeSchema"}, "lDAPDisplayName": {"nisNetgroupTriple"}, "attributeID": {"1.3.6.1.1.1.1.14"},
		}),
		ldap.NewEntry("CN=memberNisNetgroup,"+base, map[string][]string{
			"objectClass": {"attributeSchema"}, "lDAPDisplayName": {"memberNisNetgroup"}, "attributeID": {"1.3.6.1.1.1.1.13"},
		}),
	}}
}

func TestUnknownOrMalformedSchemaCannotCertifyAbsence(t *testing.T) {
	for _, mode := range []string{"missing", "nil", "wrong-oid", "wrong-class", "wrong-name", "wrong-dn", "duplicate", "referral", "nil-entry"} {
		t.Run(mode, func(t *testing.T) {
			scans := 0
			session := &fixtureSession{
				search: func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
					scans++
					return terminal(), nil
				},
				schema: func() *ldap.SearchResult {
					result := schemaEntries()
					switch mode {
					case "missing":
						result.Entries = nil
					case "nil":
						return nil
					case "wrong-oid":
						result.Entries[0].GetAttributeValues("governsID")[0] = "1.2.3"
					case "wrong-class":
						result.Entries[0].GetAttributeValues("objectClass")[0] = "user"
					case "wrong-name":
						result.Entries[0].GetAttributeValues("lDAPDisplayName")[0] = "foreign"
					case "wrong-dn":
						result.Entries[0].DN = "CN=other,DC=foreign,DC=test"
					case "duplicate":
						result.Entries[1] = result.Entries[0]
					case "referral":
						result.Referrals = []string{"ldap://foreign.test"}
					case "nil-entry":
						result.Entries[0] = nil
					}
					return result
				},
			}
			if got, err := Read(t.Context(), nil, session, sourceBase, "absent"); got != nil || !errors.Is(err, ErrSchema) {
				t.Fatal("unqualified schema became authoritative absence", got, err)
			}
			if scans != 0 {
				t.Fatal("unknown schema reached the data provider", scans)
			}
		})
	}
}
