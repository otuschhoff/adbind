package prompt_test

import (
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/ad/kerberos/prompt"
)

func TestValidUsername(t *testing.T) {
	t.Parallel()

	for _, valid := range []string{
		"alice",
		"alice.smith",
		"svc-app_01",
		"WORKSTATION$",
		"müller",
	} {
		if !prompt.ValidUsername(valid) {
			t.Errorf("ValidUsername(%q) = false, want true", valid)
		}
	}

	for _, invalid := range []string{
		"",
		" ",
		"alice smith",
		"alice\tsmith",
		"alice\n",
		"alice\x00",
		"alice@example.com",
		"DOMAIN\\alice",
		"host/alice",
		"alice\u200b", // Unicode Cf (zero-width space)
		string([]byte{0xff, 0xfe}),
	} {
		if prompt.ValidUsername(invalid) {
			t.Errorf("ValidUsername(%q) = true, want false", invalid)
		}
	}
}

func TestPasswordInputValidation(t *testing.T) {
	t.Parallel()

	var nilCtx context.Context
	if _, _, err := prompt.Password(nilCtx, prompt.PasswordRequest{Domain: "example.test"}); err == nil {
		t.Fatal("Password(nil ctx) succeeded")
	}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := prompt.Password(canceled, prompt.PasswordRequest{Domain: "example.test"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Password(canceled) err = %v, want context.Canceled", err)
	}

	if _, _, err := prompt.Password(t.Context(), prompt.PasswordRequest{}); err == nil {
		t.Fatal("Password(empty request) succeeded")
	}
}
