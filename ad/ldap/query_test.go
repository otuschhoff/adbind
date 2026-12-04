package ldap

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/internal/testldap"
)

func TestSDKQueryBaseObject(t *testing.T) {
	var calls atomic.Int32
	client, _ := fixtureClient(t, func(request *ber.Packet) ([][]byte, error) {
		id, err := testldap.RequestID(request)
		if err != nil {
			return nil, err
		}
		calls.Add(1)
		return [][]byte{testldap.Done(id, ResultNoSuchObject, nil)}, nil
	}, nil)
	request := SearchRequest{BaseDN: "CN=missing,DC=example,DC=test", Filter: "(objectClass=*)"}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if rows, err := client.Query(ctx, request); len(rows) != 0 || !errors.Is(err, context.Canceled) || calls.Load() != 0 {
		t.Fatal("canceled query reached the server", rows, err)
	}
	if rows, err := client.Query(t.Context(), request); len(rows) != 0 || !IsResultCode(err, ResultNoSuchObject) || calls.Load() != 1 {
		t.Fatal("base-object error or request count changed", rows, err)
	}
}
