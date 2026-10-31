package main

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/client"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/ldapclient"
)

type fakeClient struct {
	entry              *client.Entry
	queryErr, closeErr error
	closed             bool
	t                  *testing.T
}

func (owner *fakeClient) FindUnique(_ context.Context, _ directory.Selector, attributes []string) (*client.Entry, error) {
	if !reflect.DeepEqual(attributes, []string{"mail"}) {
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

func TestBareMailboxPolicy(t *testing.T) {
	for _, value := range []string{"alice@example.test", "a+b@example.test"} {
		if err := bareMailbox(value); err != nil {
			t.Fatal(value, err)
		}
	}
	for _, value := range []string{"", "alice", " Alice@example.test", "Name <alice@example.test>", "a@example.test,b@example.test", "a@example.test\r\nBcc: other@example.test", "a@example.test\x00", "ü@example.test", "\"a b\"@example.test"} {
		if err := bareMailbox(value); err == nil {
			t.Fatal("unsafe or unsupported mailbox accepted", value)
		}
	}
}

func TestLookupPreservesOutcomesAndSurfacesCleanup(t *testing.T) {
	selector, err := directory.UserBySAM("alice")
	if err != nil {
		t.Fatal(err)
	}
	entry := &client.Entry{DN: "CN=alice", Attributes: []ldapclient.Attribute{{Name: "mail", Values: [][]byte{[]byte("alice@example.test")}}}}
	cause := errors.New("cleanup failed")
	for _, test := range []struct{ query, close error }{
		{}, {directory.ErrNotFound, nil}, {directory.ErrAmbiguous, nil}, {nil, cause}, {directory.ErrNotFound, cause},
	} {
		owner := &fakeClient{entry: entry, queryErr: test.query, closeErr: test.close, t: t}
		value, err := lookup(t.Context(), owner, selector)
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
