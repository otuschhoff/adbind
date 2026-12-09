package kerberos

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/spnego"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestBorrowedCacheContextOwnershipClockAndNoDiscovery(t *testing.T) {
	options, peer, snapshot := externalFixture(t)
	before, marshalErr := snapshot.Marshal()
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	defer clear(before)
	t.Setenv("KRB5CCNAME", "FILE:/must-not-be-read")
	t.Setenv("KRB5_CLIENT_KTNAME", "/must-not-be-read")
	for _, offset := range []time.Duration{0, 7*time.Minute + 123*time.Millisecond, -7*time.Minute - 123*time.Millisecond} {
		cacheCopy := new(credentials.CCache)
		if err := cacheCopy.Unmarshal(before); err != nil {
			t.Fatal(err)
		}
		for _, entry := range cacheCopy.GetEntries() {
			entry.StartTime = entry.StartTime.Add(offset)
			entry.EndTime = entry.EndTime.Add(offset)
		}
		security, err := NewBorrowedSecurityContext(t.Context(), BorrowedOptions{
			Cache: cacheCopy, Principal: "MACHINE$@EXAMPLE.TEST", Realm: "EXAMPLE.TEST", ClockOffset: offset,
			KDCProvider: options.KDCProvider, DialContext: peer.dial,
		}, "ldap/dc.example.test@EXAMPLE.TEST", nil)
		if err != nil {
			t.Fatal(err)
		}
		credential.EraseCredentialExport(cacheCopy)
		if !SecurityContextTicketMetadata(security).EndTime.Available {
			t.Fatal("borrowed wrapper lost retained ticket metadata")
		}
		encoded, more, err := security.InitSecContext("ldap/dc.example.test@EXAMPLE.TEST", nil)
		if err != nil || !more || len(encoded) == 0 {
			t.Fatal("borrowed context handshake", more, err)
		}
		var token spnego.KRB5Token
		if err := token.Unmarshal(encoded); err != nil {
			t.Fatal(err)
		}
		for _, entry := range snapshot.GetEntries() {
			if entry.Server.PrincipalName.PrincipalNameString() != "ldap/dc.example.test" {
				continue
			}
			if decryptErr := token.APReq.DecryptAuthenticator(entry.Key); decryptErr != nil {
				t.Fatalf("offset %v: %v", offset, decryptErr)
			}
			reply, replyErr := messages.NewAPRepFromAuthenticator(token.APReq.Authenticator, entry.Key, types.EncryptionKey{}, 23)
			if replyErr != nil {
				t.Fatal(replyErr)
			}
			response := spnego.NewKRB5TokenAPREP(reply, false)
			body, encodeErr := response.Marshal()
			if encodeErr != nil {
				t.Fatal(encodeErr)
			}
			_, more, handshakeErr := security.InitSecContext("ldap/dc.example.test@EXAMPLE.TEST", body)
			clear(body)
			if handshakeErr != nil || more {
				t.Fatal("clock-adjusted mutual authentication", more, handshakeErr)
			}
		}
		auth := token.APReq.Authenticator
		stamp := auth.CTime.Add(time.Duration(auth.Cusec) * time.Microsecond)
		if delta := time.Since(stamp.Add(-offset)); delta < -time.Second || delta > time.Second {
			t.Fatal("AP-REQ did not honor application clock policy", delta)
		}
		if err := security.RequireConfidentiality(); err == nil {
			t.Fatal("accepted protection change after handshake")
		}
		if err := security.DeleteSecContext(); err != nil {
			t.Fatal(err)
		}
		if err := security.DeleteSecContext(); err != nil {
			t.Fatal(err)
		}
	}
	after, err := snapshot.Marshal()
	defer clear(after)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("factory mutated the caller's cache", err)
	}
}

func TestBorrowedContextRejectsSourcesIdentityAndCancellation(t *testing.T) {
	_, _, snapshot := externalFixture(t)
	for _, options := range []BorrowedOptions{
		{},
		{Cache: snapshot, Native: true, Principal: "MACHINE$@EXAMPLE.TEST", Realm: "EXAMPLE.TEST"},
		{Cache: snapshot, Principal: "OTHER@EXAMPLE.TEST", Realm: "EXAMPLE.TEST"},
		{Cache: snapshot, Principal: "MACHINE$@OTHER.TEST", Realm: "OTHER.TEST"},
	} {
		if value, err := NewBorrowedSecurityContext(t.Context(), options, "ldap/dc.example.test", nil); err == nil || value != nil {
			t.Fatal("accepted invalid borrowed configuration", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := NewBorrowedSecurityContext(ctx, BorrowedOptions{Cache: snapshot}, "ldap/dc.example.test", nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
}

func TestBorrowedClockAdjustedTGTTimers(t *testing.T) {
	options, peer, snapshot := externalFixture(t)
	for _, offset := range []time.Duration{-7 * time.Minute, 7 * time.Minute} {
		for _, entry := range snapshot.GetEntries() {
			entry.StartTime = time.Now().Add(offset).Add(-time.Minute)
			entry.EndTime = time.Now().Add(offset).Add(time.Minute)
			entry.RenewTill = time.Time{}
		}
		security, err := NewBorrowedSecurityContext(t.Context(), BorrowedOptions{
			Cache: snapshot, Principal: "MACHINE$@EXAMPLE.TEST", Realm: "EXAMPLE.TEST", ClockOffset: offset,
			KDCProvider: options.KDCProvider, DialContext: peer.dial,
		}, "ldap/other.example.test@EXAMPLE.TEST", nil)
		if err != nil {
			t.Fatal("valid skewed TGT was treated as expired", offset, err)
		}
		if err := security.DeleteSecContext(); err != nil {
			t.Fatal(err)
		}
	}
}

type borrowedCloseConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (connection *borrowedCloseConn) Close() error {
	err := connection.Conn.Close()
	connection.once.Do(func() { close(connection.closed) })
	return err
}

func TestBorrowedContextJoinsCanceledTGS(t *testing.T) {
	options, peer, snapshot := externalFixture(t)
	entered, finished := make(chan struct{}), make(chan struct{})
	closed := make(chan struct{})
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := peer.dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &borrowedCloseConn{Conn: connection, closed: closed}, nil
	}
	peer.before = func(ctx context.Context, _ []byte) {
		close(entered)
		<-ctx.Done()
		close(finished)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := NewBorrowedSecurityContext(ctx, BorrowedOptions{
			Cache: snapshot, Principal: "MACHINE$@EXAMPLE.TEST", Realm: "EXAMPLE.TEST",
			KDCProvider: options.KDCProvider, DialContext: dial,
		}, "ldap/other.example.test@EXAMPLE.TEST", nil)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("TGS exchange did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		select {
		case <-closed:
		default:
			t.Fatal("returned before canceled client connection closed")
		}
		// The simulated remote server is fixture-owned, not joined by a client.
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Fatal("synthetic KDC ignored cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("factory did not join canceled exchange")
	}
}
