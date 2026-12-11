package adcli

import (
	"bytes"
	"context"
	"errors"
	"os/user"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/kerberos/prompt"
	"github.com/otuschhoff/adbind/ad/observe"
)

type fakePromptTerminal struct {
	input     *bytes.Buffer
	output    bytes.Buffer
	password  []byte
	passErr   error
	closeErr  error
	closed    bool
	onReadPwd func()
}

func (f *fakePromptTerminal) Read(p []byte) (int, error) {
	return f.input.Read(p)
}

func (f *fakePromptTerminal) Write(p []byte) (int, error) {
	return f.output.Write(p)
}

func (f *fakePromptTerminal) ReadPassword(_ context.Context) ([]byte, error) {
	if f.onReadPwd != nil {
		f.onReadPwd()
	}
	if f.passErr != nil {
		return nil, f.passErr
	}
	out := make([]byte, len(f.password))
	copy(out, f.password)
	return out, nil
}

func (f *fakePromptTerminal) Close() error {
	f.closed = true
	return f.closeErr
}

func TestPromptPasswordCredentialsDefaultUserAndHooks(t *testing.T) {
	t.Parallel()

	term := &fakePromptTerminal{
		input:    bytes.NewBufferString("\n"),
		password: []byte("s3cr3t"),
	}
	var prompted bool
	var events []observe.Event

	principal, password, err := PromptPasswordCredentials(t.Context(), PasswordPromptConfig{
		Domain:                "example.test",
		Realm:                 "example.test",
		Notice:                "Signing in with a password.",
		SuppressPersistNotice: true,
		OnPasswordPrompt:      func() { prompted = true },
		Hooks: observe.Hooks{
			Observe: func(_ context.Context, ev observe.Event) {
				events = append(events, ev)
			},
		},
		CurrentUser: func() (*user.User, error) {
			return &user.User{Username: `EXAMPLE\alice`}, nil
		},
		OpenTerminal: func() (prompt.Terminal, error) {
			return term, nil
		},
	})
	if err != nil {
		t.Fatalf("PromptPasswordCredentials: %v", err)
	}
	defer clear(password)

	if principal != "alice@EXAMPLE.TEST" || string(password) != "s3cr3t" {
		t.Fatalf("got (%q, %q), want (alice@EXAMPLE.TEST, s3cr3t)", principal, string(password))
	}
	if !prompted || !term.closed {
		t.Fatalf("expected OnPasswordPrompt and Close, got prompted=%v closed=%v", prompted, term.closed)
	}
	if !strings.Contains(term.output.String(), "Signing in with a password.") {
		t.Fatalf("expected notice in terminal output, got %q", term.output.String())
	}
	if len(events) != 2 || events[0].Operation != OpLocalUserLookup || events[1].Operation != OpCredentialPrompt {
		t.Fatalf("unexpected observe events: %+v", events)
	}
	if events[0].Outcome != observe.Success || events[1].Outcome != observe.Success {
		t.Fatalf("expected success outcomes, got %+v", events)
	}
}

func TestPromptPasswordCredentialsExplicitPrincipalAndErrors(t *testing.T) {
	t.Parallel()

	// Explicit principal skips CurrentUser lookup.
	term := &fakePromptTerminal{
		input:    bytes.NewBuffer(nil),
		password: []byte("hunter2"),
	}
	principal, password, err := PromptPasswordCredentials(t.Context(), PasswordPromptConfig{
		Domain:    "example.test",
		Principal: "bob",
		CurrentUser: func() (*user.User, error) {
			t.Fatal("CurrentUser must not be called when Principal is set")
			return nil, errors.New("unexpected")
		},
		OpenTerminal: func() (prompt.Terminal, error) {
			return term, nil
		},
	})
	if err != nil || principal != "bob@EXAMPLE.TEST" || string(password) != "hunter2" {
		t.Fatalf("got (%q, %q, %v)", principal, string(password), err)
	}
	clear(password)

	// Missing Domain and Realm fails closed.
	if _, _, missingErr := PromptPasswordCredentials(t.Context(), PasswordPromptConfig{}); missingErr == nil {
		t.Fatal("expected error when both Domain and Realm are empty")
	}

	// Canceled context fails before opening terminal.
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err = PromptPasswordCredentials(canceled, PasswordPromptConfig{
		Realm:     "EXAMPLE.TEST",
		Principal: "bob",
		OpenTerminal: func() (prompt.Terminal, error) {
			t.Fatal("OpenTerminal must not be called on canceled context")
			return nil, errors.New("unexpected")
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Close error fails and returns nil password slice.
	closeFailTerm := &fakePromptTerminal{
		input:    bytes.NewBuffer(nil),
		password: []byte("secret"),
		closeErr: errors.New("close failed"),
	}
	_, pwd, err := PromptPasswordCredentials(t.Context(), PasswordPromptConfig{
		Realm:        "EXAMPLE.TEST",
		Principal:    "bob",
		OpenTerminal: func() (prompt.Terminal, error) { return closeFailTerm, nil },
	})
	if err == nil || !strings.Contains(err.Error(), "close failed") || pwd != nil {
		t.Fatalf("expected close error and nil password, got (%v, %v)", pwd, err)
	}

	// Nil context fails closed without panicking.
	var nilCtx context.Context
	if _, _, nilCtxErr := PromptPasswordCredentials(nilCtx, PasswordPromptConfig{Realm: "EXAMPLE.TEST"}); nilCtxErr == nil {
		t.Fatal("expected error for nil context")
	}

	// OpenTerminal returning (nil, nil) fails closed without panicking.
	if _, _, nilTermErr := PromptPasswordCredentials(t.Context(), PasswordPromptConfig{
		Realm:        "EXAMPLE.TEST",
		Principal:    "bob",
		OpenTerminal: func() (prompt.Terminal, error) { return nil, nil },
	}); nilTermErr == nil {
		t.Fatal("expected error for nil terminal")
	}

	// CurrentUser returning (nil, nil) emits a Failed local_user_lookup event.
	var userEvents []observe.Event
	if _, _, nilUserErr := PromptPasswordCredentials(t.Context(), PasswordPromptConfig{
		Realm:       "EXAMPLE.TEST",
		CurrentUser: func() (*user.User, error) { return nil, nil },
		Hooks: observe.Hooks{
			Observe: func(_ context.Context, ev observe.Event) {
				userEvents = append(userEvents, ev)
			},
		},
	}); nilUserErr == nil {
		t.Fatal("expected error when CurrentUser returns (nil, nil)")
	}
	if len(userEvents) != 1 || userEvents[0].Operation != OpLocalUserLookup || userEvents[0].Outcome != observe.Failed {
		t.Fatalf("expected failed %s event, got %+v", OpLocalUserLookup, userEvents)
	}
}
