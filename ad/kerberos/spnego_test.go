package kerberos

import (
	"context"
	"testing"

	"github.com/otuschhoff/gokrb5/v9/client"
	krb5gssapi "github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/spnego"
)

func TestSPNEGOContextGuards(t *testing.T) {
	t.Parallel()

	var nilLease *Lease
	if _, err := nilLease.NewSPNEGOContext(context.Background(), "cifs/dc01.example.com"); err == nil {
		t.Fatal("expected error for nil lease")
	}

	var nilCtx context.Context
	if _, err := NewSPNEGOContextFromClient(nilCtx, &client.Client{}, "cifs/dc01.example.com"); err == nil {
		t.Fatal("expected error for nil context")
	}
	if _, err := NewSPNEGOContextFromClient(context.Background(), nil, "cifs/dc01.example.com"); err == nil {
		t.Fatal("expected error for nil client")
	}
	if _, err := NewSPNEGOContextFromClient(context.Background(), &client.Client{}, "   "); err == nil {
		t.Fatal("expected error for empty SPN")
	}

	released := 0
	ctx := &SPNEGOContext{
		release: func() { released++ },
	}
	if !ctx.OID().Equal(krb5gssapi.OIDSPNEGO.OID()) {
		t.Fatalf("OID() = %v, want %v", ctx.OID(), krb5gssapi.OIDSPNEGO.OID())
	}
	if _, err := ctx.InitSecContext(); err == nil {
		t.Fatal("expected error for uninitialized SPNEGOContext.InitSecContext")
	}
	if _, err := ctx.AcceptSecContext([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for uninitialized SPNEGOContext.AcceptSecContext")
	}
	if got := ctx.Sum([]byte("data")); got != nil {
		t.Fatalf("Sum() = %x, want nil", got)
	}
	if got := ctx.SessionKey(); got != nil {
		t.Fatalf("SessionKey() = %x, want nil", got)
	}

	bounded := &SPNEGOContext{spnego: &spnego.SPNEGO{}}
	if _, err := bounded.AcceptSecContext(nil); err == nil {
		t.Fatal("expected error for empty SPNEGO response token")
	}
	if _, err := bounded.AcceptSecContext(make([]byte, maxSPNEGOTokenBytes+1)); err == nil {
		t.Fatal("expected error for oversized SPNEGO response token")
	}

	if err := ctx.Delete(); err != nil {
		t.Fatalf("Delete() = %v, want nil", err)
	}
	if err := ctx.Delete(); err != nil {
		t.Fatalf("second Delete() = %v, want nil", err)
	}
	if released != 1 {
		t.Fatalf("release called %d times, want 1", released)
	}
}
