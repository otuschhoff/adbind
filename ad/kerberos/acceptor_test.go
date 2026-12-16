package kerberos_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/kerberos"
	vendor "github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestNewAcceptorLifecycle(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix keytab permission fixture")
	}

	if _, err := kerberos.NewAcceptor(kerberos.AcceptorOptions{}); err == nil {
		t.Fatal("expected empty keytab path to fail")
	}

	fixture := vendor.New()
	if err := fixture.AddEntry("smtp/mail.example.test", "EXAMPLE.TEST", []byte("synthetic-secret"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	defer clear(fixture.Entries[0].Key.KeyValue)
	raw, err := fixture.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	path := filepath.Join(t.TempDir(), "service.keytab")
	if writeErr := os.WriteFile(path, raw, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	acceptor, err := kerberos.NewAcceptor(kerberos.AcceptorOptions{
		Keytab:           path,
		ServicePrincipal: "smtp/mail.example.test",
	})
	if err != nil {
		t.Fatalf("NewAcceptor: %v", err)
	}
	sess, err := acceptor.NewSession(t.Context(), nil)
	if err != nil || sess == nil {
		t.Fatalf("NewSession = (%v, %v)", sess, err)
	}
	if closeErr := sess.Close(); closeErr != nil {
		t.Fatalf("session.Close: %v", closeErr)
	}
	if closeErr := acceptor.Close(); closeErr != nil {
		t.Fatalf("acceptor.Close: %v", closeErr)
	}
	if _, closedErr := acceptor.NewSession(t.Context(), nil); !errors.Is(closedErr, kerberos.ErrClosed) {
		t.Fatalf("expected ErrClosed after Close, got %v", closedErr)
	}
}
