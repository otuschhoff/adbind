package kerberos

import (
	"context"
	"errors"
	"testing"
)

func TestScopedContextRetainsCredentialUntilDeleted(t *testing.T) {
	owner, _ := fixtureOwner(t, nil, &fixture{})
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	security, err := lease.NewSecurityContext(t.Context(), "host/dc.example.test@EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := security.DeleteSecContext(); err != nil {
			t.Error(err)
		}
	}()
	if err := security.RequireConfidentiality(); err != nil {
		t.Fatal(err)
	}
	lease.Release()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := owner.Close(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("GSSAPI setup reference disappeared", err)
	}
	if token, more, err := security.InitSecContext("host/dc.example.test@EXAMPLE.TEST", nil); err != nil || !more || len(token) == 0 {
		t.Fatal("closing credentials destroyed retained handshake", more, err)
	}
	if err := security.DeleteSecContext(); err != nil {
		t.Fatal(err)
	}
	if err := security.DeleteSecContext(); err != nil {
		t.Fatal("repeated context deletion", err)
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}
