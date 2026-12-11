package directory_test

import (
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

type stubMailboxFinder struct {
	entry *adldap.Entry
	err   error
	attrs []string
}

func (f *stubMailboxFinder) FindUnique(_ context.Context, _ directory.Selector, attrs []string) (*adldap.Entry, error) {
	f.attrs = append([]string(nil), attrs...)
	return f.entry, f.err
}

func TestLookupCanonicalMailbox(t *testing.T) {
	t.Parallel()

	// 1. Regular user with primary SMTP proxyAddress.
	finder := &stubMailboxFinder{
		entry: &adldap.Entry{
			DN: "CN=Alice,DC=example,DC=test",
			Attributes: []adldap.Attribute{
				{Name: "proxyAddresses", Values: [][]byte{[]byte("SMTP:Alice@Example.Test"), []byte("smtp:alias@example.test")}},
				{Name: "mail", Values: [][]byte{[]byte("other@example.test")}},
				{Name: schema.AttrObjectClass, Values: [][]byte{[]byte("top"), []byte("user")}},
			},
		},
	}
	got, err := directory.LookupCanonicalMailbox(t.Context(), finder, "alice@EXAMPLE.TEST", "EXAMPLE.TEST")
	if err != nil || got.Address != "Alice@Example.Test" || got.IsComputer {
		t.Fatalf("LookupCanonicalMailbox(user) = (%+v, %v)", got, err)
	}

	// 2. Mail-less computer account sets IsComputer=true, err=nil.
	compFinder := &stubMailboxFinder{
		entry: &adldap.Entry{
			DN: "CN=HOST01,CN=Computers,DC=example,DC=test",
			Attributes: []adldap.Attribute{
				{Name: schema.AttrObjectClass, Values: [][]byte{[]byte("top"), []byte("person"), []byte("user"), []byte("computer")}},
			},
		},
	}
	comp, err := directory.LookupCanonicalMailbox(t.Context(), compFinder, "HOST01$@EXAMPLE.TEST", "EXAMPLE.TEST")
	if err != nil || !comp.IsComputer || comp.Address != "" {
		t.Fatalf("LookupCanonicalMailbox(computer) = (%+v, %v)", comp, err)
	}

	// 3. Mail-less regular user preserves ErrMissingAttribute.
	noMailUser := &stubMailboxFinder{
		entry: &adldap.Entry{
			DN: "CN=NoMail,DC=example,DC=test",
			Attributes: []adldap.Attribute{
				{Name: schema.AttrObjectClass, Values: [][]byte{[]byte("top"), []byte("user")}},
			},
		},
	}
	if _, err := directory.LookupCanonicalMailbox(t.Context(), noMailUser, "nomail@EXAMPLE.TEST", "EXAMPLE.TEST"); !errors.Is(err, directory.ErrMissingAttribute) {
		t.Fatalf("expected ErrMissingAttribute for mail-less user, got %v", err)
	}

	// 4. Nil finder rejected.
	if _, err := directory.LookupCanonicalMailbox(t.Context(), nil, "alice@EXAMPLE.TEST", "EXAMPLE.TEST"); err == nil {
		t.Fatal("expected error for nil finder")
	}
}
