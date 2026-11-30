package domain

import (
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
)

func TestUnsupportedMachineBackendCannotOwnDomain(t *testing.T) {
	for _, backend := range []credentialbackend.Kind{credentialbackend.SSPI, "unknown"} {
		d, err := New(nil, Config{CredentialBackend: backend})
		if d != nil || err == nil || (backend == credentialbackend.SSPI && !errors.Is(err, credentialbackend.ErrUnavailable)) {
			t.Fatal("unsupported backend created domain resources", backend, err)
		}
	}
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(t.Context(), Config{CredentialBackend: credentialbackend.SSPI}); !errors.Is(err, credentialbackend.ErrUnavailable) {
		t.Fatal("start bypassed backend ownership", err)
	}
}
