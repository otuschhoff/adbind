package directory

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

type objectFinder struct {
	entry      *adldap.Entry
	err        error
	filter     string
	attributes []string
}

func (finder *objectFinder) FindUnique(_ context.Context, selector Selector, attributes []string) (*adldap.Entry, error) {
	finder.filter, finder.attributes = selector.filter, append([]string(nil), attributes...)
	return finder.entry, finder.err
}

func objectEntry(class, account string) *adldap.Entry {
	classes := [][]byte{[]byte("top"), []byte(class)}
	if class == "user" {
		classes = append(classes, []byte("person"))
	}
	return &adldap.Entry{DN: "CN=alice,DC=example,DC=test", Attributes: []adldap.Attribute{
		{Name: "objectClass", Values: classes},
		{Name: "sAMAccountName", Values: [][]byte{[]byte(account)}},
	}}
}

func TestTypedObjectsEscapeSelectorsAndOwnSnapshots(t *testing.T) {
	name := "a*)(sAMAccountName=*)"
	finder := &objectFinder{entry: objectEntry("user", name)}
	user, err := NewUsers(finder).FindBySAM(t.Context(), name)
	if err != nil || user.SAMAccountName != name || user.DN != finder.entry.DN || user.DisplayName != "" {
		t.Fatal(user, err)
	}
	if finder.filter != `(&(objectCategory=person)(objectClass=user)(sAMAccountName=a\2a\29\28sAMAccountName=\2a\29))` ||
		!reflect.DeepEqual(finder.attributes, []string{"objectClass", "sAMAccountName", "userPrincipalName", "displayName", "mail", "proxyAddresses"}) {
		t.Fatal("unsafe selector or projection", finder.filter, finder.attributes)
	}
	finder.entry.Attributes[1].Values[0][0] = 'z'
	if value, valueErr := SingleValue(user.Entry, "sAMAccountName"); valueErr != nil || value != name {
		t.Fatal("snapshot aliases producer", value, valueErr)
	}
	if _, mailErr := user.CanonicalMail(); !errors.Is(mailErr, ErrMissingAttribute) {
		t.Fatal("mail-less user is not a recipient", mailErr)
	}
	finder.entry = objectEntry("group", name)
	group, err := NewGroups(finder).FindBySAM(t.Context(), name)
	if err != nil || group.SAMAccountName != name || group.Description != "" {
		t.Fatal(group, err)
	}
	if finder.filter != `(&(objectClass=group)(sAMAccountName=a\2a\29\28sAMAccountName=\2a\29))` ||
		!reflect.DeepEqual(finder.attributes, []string{"objectClass", "sAMAccountName", "displayName", "description", "mail", "proxyAddresses"}) {
		t.Fatal("group selector/projection", finder.filter, finder.attributes)
	}
	if _, err := group.CanonicalMail(); !errors.Is(err, ErrMissingAttribute) {
		t.Fatal(err)
	}
}

func TestTypedObjectsRejectIncompleteMalformedAndAmbiguousData(t *testing.T) {
	cause := errors.New("incomplete LDAP result")
	for _, class := range []string{"user", "group"} {
		read := func(finder *objectFinder, name string) error {
			if class == "user" {
				_, err := NewUsers(finder).FindBySAM(t.Context(), name)
				return err
			}
			_, err := NewGroups(finder).FindBySAM(t.Context(), name)
			return err
		}
		for _, test := range []struct {
			name string
			edit func(*adldap.Entry)
			want error
		}{
			{"bad DN", func(entry *adldap.Entry) { entry.DN = "invalid" }, ErrMalformed},
			{"wrong account", func(entry *adldap.Entry) { entry.Attributes[1].Values[0] = []byte("other") }, ErrMalformed},
			{"no account", func(entry *adldap.Entry) { entry.Attributes = entry.Attributes[:1] }, ErrMissingAttribute},
			{"duplicate account", func(entry *adldap.Entry) { entry.Attributes = append(entry.Attributes, entry.Attributes[1]) }, ErrAmbiguousAttribute},
			{"wrong class", func(entry *adldap.Entry) { entry.Attributes[0].Values = [][]byte{[]byte("other")} }, ErrMalformed},
			{"no class", func(entry *adldap.Entry) { entry.Attributes[0].Values = nil }, ErrMissingAttribute},
			{"duplicate class", func(entry *adldap.Entry) { entry.Attributes = append(entry.Attributes, entry.Attributes[0]) }, ErrAmbiguousAttribute},
			{"ambiguous display", func(entry *adldap.Entry) {
				entry.Attributes = append(entry.Attributes, adldap.Attribute{Name: "displayName", Values: [][]byte{[]byte("one"), []byte("two")}})
			}, ErrAmbiguousAttribute},
		} {
			t.Run(class+"/"+test.name, func(t *testing.T) {
				entry := objectEntry(class, "alice")
				test.edit(entry)
				if err := read(&objectFinder{entry: entry}, "alice"); !errors.Is(err, test.want) {
					t.Fatal(err)
				}
			})
		}
		for _, err := range []error{cause, ErrNotFound, ErrAmbiguous} {
			if actual := read(&objectFinder{entry: objectEntry(class, "alice"), err: err}, "alice"); !errors.Is(actual, err) {
				t.Fatal("partial/failed data became an object", actual)
			}
		}
		for _, name := range []string{"", "a\x00b", strings.Repeat("a", 1025)} {
			if err := read(&objectFinder{}, name); err == nil {
				t.Fatal("invalid name accepted")
			}
		}
		if err := read(&objectFinder{}, "alice"); !errors.Is(err, ErrMalformed) {
			t.Fatal("nil entry accepted", err)
		}
	}
	entry := objectEntry("user", "alice")
	entry.Attributes[0].Values = append(entry.Attributes[0].Values, []byte("computer"))
	if _, err := NewUsers(&objectFinder{entry: entry}).FindBySAM(t.Context(), "alice"); !errors.Is(err, ErrMalformed) {
		t.Fatal("computer became a user", err)
	}
	if _, err := NewUsers(nil).FindBySAM(t.Context(), "alice"); err == nil {
		t.Fatal("missing reader")
	}
	if _, err := NewGroups(nil).FindBySAM(t.Context(), "alice"); err == nil {
		t.Fatal("missing reader")
	}
	finder := &objectFinder{entry: objectEntry("user", "alice")}
	var missing context.Context
	if _, err := NewUsers(finder).FindBySAM(missing, "alice"); err == nil {
		t.Fatal("nil user context accepted")
	}
	if _, err := NewGroups(finder).FindBySAM(missing, "alice"); err == nil {
		t.Fatal("nil group context accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := NewUsers(finder).FindBySAM(ctx, "alice"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := NewGroups(finder).FindBySAM(ctx, "alice"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	var user *User
	var group *Group
	if _, err := user.CanonicalMail(); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	if _, err := group.CanonicalMail(); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}
