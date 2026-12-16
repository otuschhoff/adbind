package adclient_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/internal/kdc"
	"github.com/otuschhoff/adbind/ad/internal/testkdc"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestNewFixedLeaseAuthenticatorValidation(t *testing.T) {
	t.Parallel()

	// Non-cancellable validity context rejected.
	if _, err := adclient.NewFixedLeaseAuthenticator(context.Background(), nil); err == nil {
		t.Fatal("expected error for non-cancellable validity context")
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// Nil lease rejected.
	if _, err := adclient.NewFixedLeaseAuthenticator(ctx, nil); err == nil {
		t.Fatal("expected error for nil lease")
	}

	// Already-canceled validity rejected.
	canceled, cancelNow := context.WithCancel(t.Context())
	cancelNow()
	if _, err := adclient.NewFixedLeaseAuthenticator(canceled, new(kerberos.Lease)); !errors.Is(err, adclient.ErrAuthenticationInvalidated) {
		t.Fatalf("canceled validity err = %v, want ErrAuthenticationInvalidated", err)
	}

	// Nil receiver Acquire fails cleanly.
	var nilAuth *adclient.FixedLeaseAuthenticator
	if _, err := nilAuth.Acquire(t.Context()); err == nil {
		t.Fatal("nil FixedLeaseAuthenticator.Acquire succeeded")
	}
}

func TestFixedLeaseAuthenticatorEndToEnd(t *testing.T) {
	t.Parallel()

	const testValue = "fixed-lease-synthetic-password"
	key, _, err := crypto.GetKeyFromPassword([]byte(testValue), types.NewPrincipalName(1, "alice"), "EXAMPLE.TEST", 18, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var peers sync.WaitGroup
	peers.Go(func() {
		for {
			peer, acceptErr := listener.Accept()
			if errors.Is(acceptErr, net.ErrClosed) {
				return
			}
			if acceptErr != nil {
				t.Error(acceptErr)
				return
			}
			peers.Go(func() {
				defer func() { _ = peer.Close() }()
				_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
				req, readErr := kdc.ReadFrame(peer)
				if readErr != nil {
					return
				}
				reply, repErr := testkdc.Reply(req, key,
					types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{19}, 32)}, time.Hour)
				if repErr != nil {
					t.Error(repErr)
					return
				}
				_ = kdc.WriteFrame(peer, reply)
			})
		}
	})
	t.Cleanup(func() {
		_ = listener.Close()
		peers.Wait()
	})

	creds, err := kerberos.New(kerberos.Options{
		Source:    kerberos.SourcePassword,
		Principal: "alice@EXAMPLE.TEST",
		Realm:     "EXAMPLE.TEST",
		Password:  testValue,
		KDCProvider: kerberos.KDCProviderFunc(func(context.Context, string) ([]string, error) {
			return []string{listener.Addr().String()}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = creds.Close(context.Background()) })

	lease, err := creds.Acquire(t.Context())
	if err != nil {
		t.Fatalf("creds.Acquire: %v", err)
	}
	defer lease.Release()

	validity, revoke := context.WithCancel(t.Context())
	defer revoke()

	auth, err := adclient.NewFixedLeaseAuthenticator(validity, lease)
	if err != nil {
		t.Fatalf("NewFixedLeaseAuthenticator: %v", err)
	}
	wantID := adclient.AuthenticationIdentity{
		Principal:  "alice@EXAMPLE.TEST",
		Realm:      "EXAMPLE.TEST",
		Generation: 1,
	}
	if auth.Identity() != wantID {
		t.Fatalf("auth.Identity() = %+v, want %+v", auth.Identity(), wantID)
	}

	handle, err := auth.Acquire(t.Context())
	if err != nil {
		t.Fatalf("auth.Acquire: %v", err)
	}
	defer handle.Release()
	if id, idErr := handle.Identity(); idErr != nil || id != wantID {
		t.Fatalf("handle.Identity() = (%+v, %v), want %+v", id, idErr, wantID)
	}
	if handle.Context() != validity {
		t.Fatal("handle.Context() did not return validity context")
	}

	sc, err := handle.NewSecurityContext(t.Context(), "ldap/dc1.example.test@EXAMPLE.TEST", nil)
	if err != nil {
		t.Fatalf("handle.NewSecurityContext: %v", err)
	}
	if sc == nil {
		t.Fatal("handle.NewSecurityContext returned nil security context")
	}
	if err := sc.ConfirmBind(); err != nil {
		t.Fatalf("sc.ConfirmBind: %v", err)
	}
	if err := sc.DeleteSecContext(); err != nil {
		t.Fatalf("sc.DeleteSecContext: %v", err)
	}

	// Revoking validity must cause Acquire and NewSecurityContext to fail closed.
	revoke()
	if _, err := auth.Acquire(t.Context()); !errors.Is(err, adclient.ErrAuthenticationInvalidated) {
		t.Fatalf("post-revoke Acquire err = %v, want ErrAuthenticationInvalidated", err)
	}
	if _, err := handle.NewSecurityContext(t.Context(), "ldap/dc1.example.test@EXAMPLE.TEST", nil); !errors.Is(err, adclient.ErrAuthenticationInvalidated) {
		t.Fatalf("post-revoke NewSecurityContext err = %v, want ErrAuthenticationInvalidated", err)
	}
}
