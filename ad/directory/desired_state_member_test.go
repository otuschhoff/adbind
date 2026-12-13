package directory_test

import (
	"context"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestFilterUserAndGroupTerms(t *testing.T) {
	t.Parallel()
	if got := directory.FilterUserTerms(nil); got != "" {
		t.Fatalf("empty user terms = %q", got)
	}
	uf := directory.FilterUserTerms([]string{"alice", "bob"})
	if !strings.Contains(uf, "(sAMAccountName=alice)") || !strings.Contains(uf, "(userPrincipalName=bob)") {
		t.Fatalf("FilterUserTerms = %q", uf)
	}
	gf := directory.FilterGroupTerms([]string{"ops"}, "adm_")
	if !strings.Contains(gf, "(!(sAMAccountName=adm_*))") || !strings.Contains(gf, "(cn=*ops*)") {
		t.Fatalf("FilterGroupTerms = %q", gf)
	}
}

func TestPlanMemberDesiredState(t *testing.T) {
	t.Parallel()
	const (
		baseDN  = "DC=example,DC=test"
		aliceDN = "CN=Alice,DC=example,DC=test"
		opsDN   = "CN=Ops,DC=example,DC=test"
		devDN   = "CN=Dev,DC=example,DC=test"
	)
	aliceGUID := secdesc.GUID{1}
	opsGUID := secdesc.GUID{2}
	devGUID := secdesc.GUID{3}

	q := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
		switch {
		case strings.Contains(req.Filter, "(sAMAccountName=alice)"):
			return []adldap.Entry{{
				DN: aliceDN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrObjectGUID, Values: [][]byte{aliceGUID.Bytes()}},
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
				},
			}}, nil
		case strings.Contains(req.Filter, "(sAMAccountName=res_dev)"):
			return []adldap.Entry{{
				DN: devDN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrObjectGUID, Values: [][]byte{devGUID.Bytes()}},
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("res_dev")}},
				},
			}}, nil
		case strings.Contains(req.Filter, "(member="):
			return []adldap.Entry{{
				DN: opsDN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrObjectGUID, Values: [][]byte{opsGUID.Bytes()}},
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("res_ops")}},
				},
			}}, nil
		default:
			return nil, nil
		}
	})

	entries, ok := directory.PlanMemberDesiredState(
		t.Context(), q, baseDN, directory.ObjectKindUser,
		[]directory.MemberDesiredStateSpec{{
			Subject: directory.TypedSelector{Attribute: "account", Value: "alice"},
			Groups:  []directory.TypedSelector{{Attribute: "account", Value: "res_dev"}},
		}},
		nil,
	)
	if !ok || len(entries) != 1 || !entries[0].Planned || entries[0].Adds != 1 || entries[0].Removes != 1 {
		t.Fatalf("PlanMemberDesiredState = (%+v, %t)", entries, ok)
	}
}
