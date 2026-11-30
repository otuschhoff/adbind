package krb5

import (
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
)

func TestMachineCredentialFactoryFailsClosed(t *testing.T) {
	for _, backend := range []credentialbackend.Kind{credentialbackend.SSPI, "unknown", credentialbackend.Keytab} {
		service, err := NewMachineContextService(t.Context(), nil, backend, Config{}, "")
		if service != nil || err == nil {
			t.Fatal("invalid credential owner was acquired", backend, err)
		}
		if backend == credentialbackend.SSPI && !errors.Is(err, credentialbackend.ErrUnavailable) {
			t.Fatal("SSPI returned keytab failure", err)
		}
	}
	service, err := NewMachineContextService(t.Context(), nil, credentialbackend.Keytab,
		Config{Keytab: "nonexistent-synthetic.keytab", Principal: "HOST$@EXAMPLE.TEST"}, "")
	if err != nil || service == nil {
		t.Fatal("keytab operation owner not created", err)
	}
	service.Close()
}
