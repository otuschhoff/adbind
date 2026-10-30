package directory

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/ad/ldapclient"
)

type searchFunc func(context.Context, *ldap.SearchRequest) ([]ldapclient.Entry, error)

func (search searchFunc) Search(ctx context.Context, request *ldap.SearchRequest) ([]ldapclient.Entry, error) {
	return search(ctx, request)
}

func TestUniqueMailWithoutPOSIXAndOwnedData(t *testing.T) {
	selector, err := UserBySAM("a*)(uidNumber=*)")
	if err != nil {
		t.Fatal(err)
	}
	entry := ldapclient.Entry{DN: "CN=alice,DC=example,DC=test", Attributes: []ldapclient.Attribute{{Name: "mail", Values: [][]byte{[]byte("alice@example.test")}}}}
	search := searchFunc(func(ctx context.Context, request *ldap.SearchRequest) ([]ldapclient.Entry, error) {
		if request.SizeLimit != 2 || !strings.Contains(request.Filter, `a\2a\29\28uidNumber=\2a\29`) || !reflect.DeepEqual(request.Attributes, []string{"mail"}) {
			t.Fatal("unsafe or POSIX-dependent query", request)
		}
		return []ldapclient.Entry{entry}, nil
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
	entry := ldapclient.Entry{DN: "CN=alice,DC=test"}
	for _, test := range []struct {
		rows      []ldapclient.Entry
		err, want error
	}{
		{nil, nil, ErrNotFound},
		{[]ldapclient.Entry{entry, entry}, nil, ErrAmbiguous},
		{[]ldapclient.Entry{entry}, cause, cause},
		{[]ldapclient.Entry{{}}, nil, ErrMalformed},
		{[]ldapclient.Entry{{DN: "invalidDN"}}, nil, ErrMalformed},
		{[]ldapclient.Entry{entry}, ldap.NewError(ldap.LDAPResultSizeLimitExceeded, cause), cause},
	} {
		search := searchFunc(func(context.Context, *ldap.SearchRequest) ([]ldapclient.Entry, error) { return test.rows, test.err })
		if result, err := FindUnique(t.Context(), search, "DC=test", selector, []string{"mail"}); result != nil || !errors.Is(err, test.want) {
			t.Fatal("false unique success", result, err, test.want)
		}
	}
	for _, test := range []struct {
		attributes []ldapclient.Attribute
		want       error
	}{
		{nil, ErrMissingAttribute},
		{[]ldapclient.Attribute{{Name: "mail", Values: [][]byte{{}}}}, ErrMissingAttribute},
		{[]ldapclient.Attribute{{Name: "mail", Values: [][]byte{[]byte("one"), []byte("two")}}}, ErrAmbiguousAttribute},
		{[]ldapclient.Attribute{{Name: "mail"}, {Name: "MAIL"}}, ErrAmbiguousAttribute},
	} {
		if value, err := SingleValue(&ldapclient.Entry{DN: "CN=test", Attributes: test.attributes}, "mail"); value != "" || !errors.Is(err, test.want) {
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
	search := searchFunc(func(ctx context.Context, request *ldap.SearchRequest) ([]ldapclient.Entry, error) {
		if request.BaseDN != "" || request.Scope != ldap.ScopeBaseObject {
			t.Fatal(request)
		}
		return []ldapclient.Entry{{Attributes: []ldapclient.Attribute{{Name: "defaultNamingContext", Values: [][]byte{[]byte("DC=example,DC=test")}}}}}, nil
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
	search := searchFunc(func(context.Context, *ldap.SearchRequest) ([]ldapclient.Entry, error) {
		return []ldapclient.Entry{{Attributes: []ldapclient.Attribute{{Name: "defaultNamingContext", Values: [][]byte{raw}}}}}, nil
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

func TestMetadataRefusesPartialAndNonRootResults(t *testing.T) {
	cause := errors.New("metadata outage")
	for _, test := range []struct {
		rows []ldapclient.Entry
		err  error
		want error
	}{
		{nil, cause, cause},
		{nil, nil, ErrMalformed},
		{[]ldapclient.Entry{{}, {}}, nil, ErrMalformed},
		{[]ldapclient.Entry{{DN: "DC=example"}}, nil, ErrMalformed},
	} {
		search := searchFunc(func(context.Context, *ldap.SearchRequest) ([]ldapclient.Entry, error) {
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
