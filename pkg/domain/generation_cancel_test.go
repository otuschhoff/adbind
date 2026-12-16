package domain

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestDomainCloseCancelsAndJoinsVerificationWithoutClosingBorrowedOwner(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("cancel-verification-only"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	body, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	path := filepath.Join(t.TempDir(), "machine.keytab")
	if writeErr := os.WriteFile(path, body, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	peer, listenErr := net.ListenPacket("udp", "127.0.0.1:0")
	if listenErr != nil {
		t.Fatal(listenErr)
	}
	t.Cleanup(func() {
		if closeErr := peer.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	cfg := Config{
		DNSDomain: "example.test", KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST",
		KerberosKDCOverride: peer.LocalAddr().String(), ExternalInfrastructure: true,
	}
	credentials := krb5.Config{Keytab: path, Principal: cfg.KerberosPrincipal, DNSDomain: cfg.DNSDomain}
	owner, err := krb5.NewMachineService(nil, cfg.CredentialBackend, credentials, cfg.KerberosKDCOverride)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if shutdownErr := owner.Shutdown(ctx); shutdownErr != nil {
			t.Error(shutdownErr)
		}
	})
	cfg.MachineService = owner
	current, err := New(nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := current.Close(); err != nil {
			t.Error(err)
		}
	})
	verified := make(chan error, 1)
	go func() { verified <- current.VerifyMachineCredentials(t.Context()) }()
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, _, err := peer.ReadFrom(make([]byte, 65535)); err != nil || n == 0 {
		t.Fatal("verification did not reach private KDC", err)
	}
	closed := make(chan error, 1)
	go func() { closed <- current.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal("domain could not drain canceled verification", err)
		}
	case <-time.After(time.Second):
		t.Fatal("domain close abandoned or failed to cancel verification")
	}
	select {
	case err := <-verified:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("canceled verification returned another verdict", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled verification did not return after domain close")
	}
	if err := owner.ValidateMachineConfig(credentials, cfg.KerberosKDCOverride); err != nil {
		t.Fatal("domain close stopped a borrowed owner", err)
	}
}
