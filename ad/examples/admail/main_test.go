package main

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

type fakeClient struct {
	entry              *adclient.Entry
	queryErr, closeErr error
	closed             bool
	t                  *testing.T
}

func (owner *fakeClient) FindUnique(_ context.Context, _ directory.Selector, attributes []string) (*adclient.Entry, error) {
	if !reflect.DeepEqual(attributes, []string{"objectClass", "sAMAccountName", "userPrincipalName", "displayName", "mail", "proxyAddresses"}) {
		owner.t.Error("unnecessary projection", attributes)
	}
	return owner.entry, owner.queryErr
}

func (owner *fakeClient) Close(ctx context.Context) error {
	owner.closed = true
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
		owner.t.Error("cleanup requires independent live deadline")
	}
	return owner.closeErr
}

func TestLookupPreservesOutcomesAndSurfacesCleanup(t *testing.T) {
	entry := &adclient.Entry{DN: "CN=alice", Attributes: []adldap.Attribute{
		{Name: "objectClass", Values: [][]byte{[]byte("person"), []byte("user")}},
		{Name: "sAMAccountName", Values: [][]byte{[]byte("alice")}},
		{Name: "mail", Values: [][]byte{[]byte("alice@example.test")}},
	}}
	cause := errors.New("cleanup failed")
	for _, test := range []struct{ query, close error }{
		{}, {directory.ErrNotFound, nil}, {directory.ErrAmbiguous, nil}, {nil, cause}, {directory.ErrNotFound, cause},
	} {
		owner := &fakeClient{entry: entry, queryErr: test.query, closeErr: test.close, t: t}
		value, err := lookup(t.Context(), owner, "alice")
		if !owner.closed {
			t.Fatal("owner leaked")
		}
		if test.query == nil && test.close == nil {
			if err != nil || value != "alice@example.test" {
				t.Fatal(value, err)
			}
		} else if value != "" || err == nil {
			t.Fatal("false recipient success", value, err)
		}
		if test.query != nil && !errors.Is(err, test.query) || test.close != nil && !errors.Is(err, test.close) {
			t.Fatal("cause lost", err)
		}
		if test.close != nil {
			var cleanup *cleanupError
			if !errors.As(err, &cleanup) {
				t.Fatal("cleanup not classified", err)
			}
		}
	}
	var output, diagnostic bytes.Buffer
	if code := run(t.Context(), nil, &output, &diagnostic); code != 64 || output.Len() != 0 || diagnostic.Len() == 0 {
		t.Fatal("invalid invocation false-success")
	}
}
