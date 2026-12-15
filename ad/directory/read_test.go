package directory

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ldap/v3"
)

type searchFunc func(context.Context, *ldap.SearchRequest) ([]adldap.Entry, error)

func (search searchFunc) Search(ctx context.Context, request *ldap.SearchRequest) ([]adldap.Entry, error) {
	return search(ctx, request)
}

func TestUniqueMailWithoutPOSIXAndOwnedData(t *testing.T) {
	selector, err := UserBySAM("a*)(uidNumber=*)")
	if err != nil {
		t.Fatal(err)
	}
	entry := adldap.Entry{DN: "CN=alice,DC=example,DC=test", Attributes: []adldap.Attribute{{Name: "mail", Values: [][]byte{[]byte("alice@example.test")}}}}
	search := searchFunc(func(_ context.Context, request *ldap.SearchRequest) ([]adldap.Entry, error) {
		if request.SizeLimit != 2 || !strings.Contains(request.Filter, `a\2a\29\28uidNumber=\2a\29`) || !reflect.DeepEqual(request.Attributes, []string{"mail"}) {
			t.Fatal("unsafe or POSIX-dependent query", request)
		}
		return []adldap.Entry{entry}, nil
	})
	result, err := FindUnique(t.Context(), search, "DC=example,DC=test", selector, []string{"mail"})
	if err != nil {
		t.Fatal(err)
	}
	value, err := SingleValue(result, "MAIL")
	if err != nil || value != "alice@example.test" {
		t.Fatal(value, err)
	}
	entry.Attributes[0].Values[0][0] = 'x'
	value, err = SingleValue(result, "mail")
	if err != nil || value != "alice@example.test" {
		t.Fatal("borrowed snapshot", value, err)
	}
}

func TestUniqueReadRefusesMissingAmbiguousPartialAndMalformed(t *testing.T) {
	selector, err := UserBySAM("alice")
	if err != nil {
		t.Fatal(err)
	}
	cause := errors.New("directory outage")
	entry := adldap.Entry{DN: "CN=alice,DC=test"}
	for _, test := range []struct {
		rows      []adldap.Entry
		err, want error
	}{
		{nil, nil, ErrNotFound},
		{[]adldap.Entry{entry, entry}, nil, ErrAmbiguous},
		{[]adldap.Entry{entry}, cause, cause},
		{[]adldap.Entry{{}}, nil, ErrMalformed},
		{[]adldap.Entry{{DN: "invalidDN"}}, nil, ErrMalformed},
		{[]adldap.Entry{entry}, ldap.NewError(ldap.LDAPResultSizeLimitExceeded, cause), cause},
	} {
		search := searchFunc(func(context.Context, *ldap.SearchRequest) ([]adldap.Entry, error) { return test.rows, test.err })
		if result, err := FindUnique(t.Context(), search, "DC=test", selector, []string{"mail"}); result != nil || !errors.Is(err, test.want) {
			t.Fatal("false unique success", result, err, test.want)
		}
	}
	for _, test := range []struct {
		attributes []adldap.Attribute
		want       error
	}{
		{nil, ErrMissingAttribute},
		{[]adldap.Attribute{{Name: "mail", Values: [][]byte{{}}}}, ErrMissingAttribute},
		{[]adldap.Attribute{{Name: "mail", Values: [][]byte{[]byte("one"), []byte("two")}}}, ErrAmbiguousAttribute},
		{[]adldap.Attribute{{Name: "mail"}, {Name: "MAIL"}}, ErrAmbiguousAttribute},
	} {
		if value, err := SingleValue(&adldap.Entry{DN: "CN=test", Attributes: test.attributes}, "mail"); value != "" || !errors.Is(err, test.want) {
			t.Fatal(value, err)
		}
	}
}

func TestMetadataAndInvalidSelectors(t *testing.T) {
	for _, name := range []string{"", "\x00", strings.Repeat("a", 1025)} {
		if _, err := UserBySAM(name); err == nil {
			t.Fatal("unbounded selector", name)
		}
	}
	search := searchFunc(func(_ context.Context, request *ldap.SearchRequest) ([]adldap.Entry, error) {
		if request.BaseDN != "" || request.Scope != ldap.ScopeBaseObject {
			t.Fatal(request)
		}
		return []adldap.Entry{{Attributes: []adldap.Attribute{{Name: "defaultNamingContext", Values: [][]byte{[]byte("DC=example,DC=test")}}}}}, nil
	})
	root, err := RootDSE(t.Context(), search)
	if err != nil {
		t.Fatal(err)
	}
	if value, err := SingleValue(root, "defaultNamingContext"); err != nil || value != "DC=example,DC=test" {
		t.Fatal(value, err)
	}
	selector, _ := UserBySAM("alice")
	if result, err := FindUnique(t.Context(), search, "invalidDN", selector, []string{"mail"}); result != nil || err == nil {
		t.Fatal(result, err)
	}
}

func TestRootDSEOwnsValues(t *testing.T) {
	raw := []byte("DC=example")
	search := searchFunc(func(context.Context, *ldap.SearchRequest) ([]adldap.Entry, error) {
		return []adldap.Entry{{Attributes: []adldap.Attribute{{Name: "defaultNamingContext", Values: [][]byte{raw}}}}}, nil
	})
	entry, err := RootDSE(t.Context(), search)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] = 'X'
	if string(entry.Attributes[0].Values[0]) != "DC=example" {
		t.Fatal("metadata retained searcher storage")
	}
}

func TestRootDSERequestAndErrorBoundary(t *testing.T) {
	want := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2, 0, false, "(objectClass=*)",
		[]string{
			"defaultNamingContext", "configurationNamingContext", "rootDomainNamingContext",
			"schemaNamingContext", "dnsHostName", "serverName",
			"domainFunctionality", "forestFunctionality", "domainControllerFunctionality",
			"isGlobalCatalogReady", "supportedControl",
		}, nil)
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("fixture canceled")
	cancel(cause)
	calls := 0
	entry, err := RootDSE(ctx, searchFunc(func(gotCtx context.Context, request *ldap.SearchRequest) ([]adldap.Entry, error) {
		calls++
		if gotCtx != ctx || !reflect.DeepEqual(request, want) {
			t.Errorf("search did not preserve context or exact request: %+v", request)
		}
		return []adldap.Entry{{}}, errors.Join(gotCtx.Err(), context.Cause(gotCtx))
	}))
	if entry != nil || !errors.Is(err, context.Canceled) || !errors.Is(err, cause) || calls != 1 {
		t.Fatalf("entry=%v error=%v calls=%d; want one search and both cancellation causes", entry, err, calls)
	}
}

func TestMetadataRefusesPartialAndNonRootResults(t *testing.T) {
	cause := errors.New("metadata outage")
	for _, test := range []struct {
		rows []adldap.Entry
		err  error
		want error
	}{
		{nil, cause, cause},
		{nil, nil, ErrMalformed},
		{[]adldap.Entry{{}, {}}, nil, ErrMalformed},
		{[]adldap.Entry{{DN: "DC=example"}}, nil, ErrMalformed},
	} {
		search := searchFunc(func(context.Context, *ldap.SearchRequest) ([]adldap.Entry, error) {
			return test.rows, test.err
		})
		if entry, err := RootDSE(t.Context(), search); entry != nil || !errors.Is(err, test.want) {
			t.Fatal("metadata false-success", entry, err)
		}
	}
	if entry, err := RootDSE(t.Context(), nil); entry != nil || err == nil {
		t.Fatal("nil searcher accepted")
	}
}
