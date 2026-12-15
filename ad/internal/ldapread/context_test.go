package ldapread

import (
	"context"
	"net"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func TestClosedLDAPSearchNeverReturnsEmptySuccess(t *testing.T) {
	for _, bounded := range []bool{false, true} {
		left, right := net.Pipe()
		conn := ldap.NewConn(left, false)
		conn.Start()
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		if err := right.Close(); err != nil {
			t.Fatal(err)
		}
		request := ldap.NewSearchRequest("DC=test", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil)
		var result *ldap.SearchResult
		var err error
		if bounded {
			result, err = SearchBounded(t.Context(), conn, request, 1024)
		} else {
			result, err = SearchContext(t.Context(), conn, request)
		}
		if result != nil || !ldap.IsErrorWithCode(err, ldap.ErrorNetwork) {
			t.Fatalf("bounded=%v closed search = %+v, %v", bounded, result, err)
		}
	}
}

type noSearch struct{ t *testing.T }

//nolint:ireturn // The fixture implements AsyncSearcher.
func (s noSearch) SearchAsync(context.Context, *ldap.SearchRequest, int) ldap.Response {
	s.t.Fatal("invalid request reached transport")
	return nil
}

func TestSearchRejectsNilRequestsBeforeTransport(t *testing.T) {
	for _, bounded := range []bool{false, true} {
		var result *ldap.SearchResult
		var err error
		if bounded {
			result, err = SearchBounded(t.Context(), noSearch{t}, nil, 1024)
		} else {
			result, err = SearchContext(t.Context(), noSearch{t}, nil)
		}
		if result != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultProtocolError) {
			t.Fatalf("bounded=%v invalid search = %+v, %v", bounded, result, err)
		}
	}
}
