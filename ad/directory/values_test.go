package directory_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

func TestValuesAndHasObjectClass(t *testing.T) {
	t.Parallel()

	entry := &adldap.Entry{
		DN: "CN=Alice,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			{Name: "ObjectClass", Values: [][]byte{[]byte("top"), []byte("person"), []byte("user")}},
			{Name: "memberOf", Values: [][]byte{[]byte("CN=A,DC=example,DC=test"), []byte("CN=B,DC=example,DC=test")}},
		},
	}

	got, err := directory.Values(entry, "MEMBEROF")
	want := []string{"CN=A,DC=example,DC=test", "CN=B,DC=example,DC=test"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Values = (%v, %v), want (%v, nil)", got, err, want)
	}
	// Defensive copy check.
	got[0] = "mutated"
	got2, err := directory.Values(entry, "memberOf")
	if err != nil || !reflect.DeepEqual(got2, want) {
		t.Fatalf("Values aliased input: %v, %v", got2, err)
	}

	if _, err := directory.Values(entry, "missing"); !errors.Is(err, directory.ErrMissingAttribute) {
		t.Fatalf("missing attr err = %v, want ErrMissingAttribute", err)
	}
	if _, err := directory.Values(nil, "memberOf"); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("nil entry err = %v, want ErrMalformed", err)
	}
	if _, err := directory.Values(entry, ""); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("empty attr err = %v, want ErrMalformed", err)
	}

	// Duplicate blocks -> ErrAmbiguousAttribute.
	dupEntry := &adldap.Entry{Attributes: []adldap.Attribute{
		{Name: "memberOf", Values: [][]byte{[]byte("A")}},
		{Name: "MEMBEROF", Values: [][]byte{[]byte("B")}},
	}}
	if _, err := directory.Values(dupEntry, "memberOf"); !errors.Is(err, directory.ErrAmbiguousAttribute) {
		t.Fatalf("duplicate block err = %v, want ErrAmbiguousAttribute", err)
	}

	// Optioned/ranged -> ErrIncompleteAttribute.
	rangedEntry := &adldap.Entry{Attributes: []adldap.Attribute{
		{Name: "memberOf;range=0-1499", Values: [][]byte{[]byte("A")}},
	}}
	if _, err := directory.Values(rangedEntry, "memberOf"); !errors.Is(err, directory.ErrIncompleteAttribute) {
		t.Fatalf("ranged attr err = %v, want ErrIncompleteAttribute", err)
	}

	// Malformed values (invalid UTF-8, NUL, CR, LF).
	for _, bad := range []string{"\xff", "a\x00b", "a\rb", "a\nb"} {
		badEntry := &adldap.Entry{Attributes: []adldap.Attribute{
			{Name: "memberOf", Values: [][]byte{[]byte(bad)}},
		}}
		if _, err := directory.Values(badEntry, "memberOf"); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("malformed value %q err = %v, want ErrMalformed", bad, err)
		}
	}

	// HasObjectClass checks.
	if ok, err := directory.HasObjectClass(entry, "USER"); err != nil || !ok {
		t.Fatalf("HasObjectClass(USER) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := directory.HasObjectClass(entry, "group"); err != nil || ok {
		t.Fatalf("HasObjectClass(group) = (%v, %v), want (false, nil)", ok, err)
	}
	emptyEntry := &adldap.Entry{DN: "CN=Empty,DC=example,DC=test"}
	if ok, err := directory.HasObjectClass(emptyEntry, "user"); err != nil || ok {
		t.Fatalf("HasObjectClass(absent) = (%v, %v), want (false, nil)", ok, err)
	}
	if _, err := directory.HasObjectClass(nil, "user"); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("HasObjectClass(nil) err = %v, want ErrMalformed", err)
	}
	if _, err := directory.HasObjectClass(entry, ""); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("HasObjectClass(empty class) err = %v, want ErrMalformed", err)
	}
}
