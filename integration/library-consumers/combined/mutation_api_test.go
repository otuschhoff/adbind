package main

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

var _ interface {
	Mutate(context.Context, adclient.MutationRequest) (adclient.MutationResult, adclient.EndpointProvenance, error)
} = (*adclient.Client)(nil)

var _ interface {
	Mutate(context.Context, adldap.MutationRequest) (adldap.MutationResult, error)
} = (*adldap.Client)(nil)

func TestPublicMutationRequestSnapshot(t *testing.T) {
	request := adclient.MutationRequest{
		Operation: adclient.MutationModify, DN: "CN=fixture,DC=example,DC=test",
		Changes: []adclient.MutationChange{{
			Operation: adclient.MutationReplaceValues,
			Attribute: adclient.MutationAttribute{Name: "jpegPhoto", Values: [][]byte{{0, 0xff, 0x80}}},
		}},
		Controls: []adclient.MutationControl{
			{OID: "1.2.3", Critical: true, Value: []byte{0, 0xff}},
			{OID: "1.2.4", Critical: true, Value: []byte{}},
			{OID: "1.2.5"},
		},
	}
	snapshot, err := request.Snapshot(adclient.ReadProfile{})
	if err != nil || !reflect.DeepEqual(snapshot, request) {
		t.Fatal("public request snapshot changed values", snapshot, err)
	}
	clear(request.Changes[0].Attribute.Values[0])
	clear(request.Controls[0].Value)
	if !bytes.Equal(snapshot.Changes[0].Attribute.Values[0], []byte{0, 0xff, 0x80}) ||
		!bytes.Equal(snapshot.Controls[0].Value, []byte{0, 0xff}) ||
		snapshot.Controls[1].Value == nil || snapshot.Controls[2].Value != nil {
		t.Fatal("public snapshot borrowed binary inputs")
	}
	if _, err := snapshot.Snapshot(adclient.ReadProfile{MaxAttributes: 2}); !errors.Is(err, adclient.ErrMutationCapacity) {
		t.Fatal("public request capacity not enforced", err)
	}
	if _, err := (adclient.MutationRequest{}).Snapshot(adclient.ReadProfile{}); !errors.Is(err, adclient.ErrInvalidMutation) {
		t.Fatal("public invalid request accepted", err)
	}
	for _, outcome := range []adclient.MutationOutcome{
		adclient.MutationNotSent, adclient.MutationApplied, adclient.MutationRejected, adclient.MutationUnknown,
	} {
		if outcome == "" {
			t.Fatal("missing public mutation outcome")
		}
	}
}
