package prompt_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/kerberos/prompt"
)

type fakeTerminal struct {
	input         *bytes.Buffer
	output        bytes.Buffer
	passwords     [][]byte
	passwordErrs  []error
	passwordCalls int
	writeErr      error
	shortWrite    bool
	failAfterN    int // if > 0, fail writes after this many Write calls
	writeCalls    int
	onReadPass    func()
	closed        bool
}

func (f *fakeTerminal) Read(p []byte) (int, error) {
	if f.input == nil {
		return 0, io.EOF
	}
	return f.input.Read(p)
}

func (f *fakeTerminal) Write(p []byte) (int, error) {
	f.writeCalls++
	if f.failAfterN > 0 && f.writeCalls > f.failAfterN {
		if f.shortWrite {
			return len(p) / 2, nil
		}
		if f.writeErr != nil {
			return 0, f.writeErr
		}
		return 0, errors.New("write failed")
	}
	if f.failAfterN == 0 {
		if f.shortWrite {
			return len(p) / 2, nil
		}
		if f.writeErr != nil {
			return 0, f.writeErr
		}
	}
	return f.output.Write(p)
}

func (f *fakeTerminal) ReadPassword(ctx context.Context) ([]byte, error) {
	if f.onReadPass != nil {
		f.onReadPass()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	idx := f.passwordCalls
	f.passwordCalls++
	var pw []byte
	if idx < len(f.passwords) {
		pw = f.passwords[idx]
	}
	var err error
	if idx < len(f.passwordErrs) {
		err = f.passwordErrs[idx]
	}
	return pw, err
}

func (f *fakeTerminal) Close() error {
	f.closed = true
	return nil
}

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

	if _, _, err := prompt.PasswordWithTerminal(t.Context(), nil, prompt.PasswordRequest{Realm: "EXAMPLE.TEST"}); err == nil {
		t.Fatal("PasswordWithTerminal(nil terminal) succeeded")
	}

	// Reject control / escape characters in Notice, ExpectedPrincipal, Domain, and Realm.
	for _, tc := range []struct {
		name string
		req  prompt.PasswordRequest
	}{
		{name: "Notice with ESC", req: prompt.PasswordRequest{Realm: "EXAMPLE.TEST", Notice: "hello\x1b[31m"}},
		{name: "Notice with newline", req: prompt.PasswordRequest{Realm: "EXAMPLE.TEST", Notice: "line1\nline2"}},
		{name: "ExpectedPrincipal with ESC", req: prompt.PasswordRequest{ExpectedPrincipal: "alice\x1b@EXAMPLE.TEST"}},
		{name: "Realm with ESC", req: prompt.PasswordRequest{Realm: "EXAMPLE\x1b.TEST"}},
		{name: "Domain with space", req: prompt.PasswordRequest{Domain: "example test"}},
	} {
		term := &fakeTerminal{passwords: [][]byte{[]byte("secret")}}
		if _, _, err := prompt.PasswordWithTerminal(t.Context(), term, tc.req); err == nil {
			t.Errorf("PasswordWithTerminal(%s) succeeded, want error", tc.name)
		}
		if term.writeCalls != 0 || term.passwordCalls != 0 {
			t.Errorf("PasswordWithTerminal(%s) touched terminal on invalid request", tc.name)
		}
	}
}

func TestPasswordWithTerminalRealmAndPrincipalSelection(t *testing.T) {
	t.Parallel()

	t.Run("explicit Realm without Domain uses uppercase realm", func(t *testing.T) {
		t.Parallel()
		term := &fakeTerminal{
			passwords: [][]byte{[]byte("secret")},
		}
		principal, pw, err := prompt.PasswordWithTerminal(t.Context(), term, prompt.PasswordRequest{
			Realm:                 "example.test",
			DefaultUsername:       "alice",
			SuppressPersistNotice: true,
			Notice:                "No usable existing credentials. Signing in with a password.",
		})
		if err != nil {
			t.Fatalf("PasswordWithTerminal() err = %v", err)
		}
		if principal != "alice@EXAMPLE.TEST" || string(pw) != "secret" {
			t.Fatalf("got (%q, %q), want (alice@EXAMPLE.TEST, secret)", principal, string(pw))
		}
		out := term.output.String()
		if !strings.Contains(out, "No usable existing credentials. Signing in with a password.\n") {
			t.Fatalf("missing Notice banner in %q", out)
		}
		if strings.Contains(out, "will not save") {
			t.Fatalf("unexpected non-persistence notice when SuppressPersistNotice=true: %q", out)
		}
		if !strings.Contains(out, "Kerberos password for alice@EXAMPLE.TEST (") || !strings.Contains(out, "to change username): ") {
			t.Fatalf("unexpected prompt label in %q", out)
		}
	})

	t.Run("Realm overrides Domain", func(t *testing.T) {
		t.Parallel()
		term := &fakeTerminal{
			passwords: [][]byte{[]byte("secret")},
		}
		principal, _, err := prompt.PasswordWithTerminal(t.Context(), term, prompt.PasswordRequest{
			Domain:          "ad.example.test",
			Realm:           "corp.test",
			DefaultUsername: "alice",
			PersistTGT:      true,
		})
		if err != nil {
			t.Fatalf("PasswordWithTerminal() err = %v", err)
		}
		if principal != "alice@CORP.TEST" {
			t.Fatalf("principal = %q, want alice@CORP.TEST", principal)
		}
	})

	t.Run("switch username accepts bare username", func(t *testing.T) {
		t.Parallel()
		term := &fakeTerminal{
			input:     bytes.NewBufferString("bob\n"),
			passwords: [][]byte{nil, []byte("pw2")},
		}
		principal, pw, err := prompt.PasswordWithTerminal(t.Context(), term, prompt.PasswordRequest{
			Realm:                 "EXAMPLE.TEST",
			DefaultUsername:       "alice",
			SuppressPersistNotice: true,
		})
		if err != nil {
			t.Fatalf("PasswordWithTerminal() err = %v", err)
		}
		if principal != "bob@EXAMPLE.TEST" || string(pw) != "pw2" {
			t.Fatalf("got (%q, %q), want (bob@EXAMPLE.TEST, pw2)", principal, string(pw))
		}
	})

	t.Run("switch username accepts case-insensitive matching realm principal", func(t *testing.T) {
		t.Parallel()
		term := &fakeTerminal{
			input:     bytes.NewBufferString("bob@example.test\n"),
			passwords: [][]byte{nil, []byte("pw2")},
		}
		principal, pw, err := prompt.PasswordWithTerminal(t.Context(), term, prompt.PasswordRequest{
			Realm:                 "EXAMPLE.TEST",
			DefaultUsername:       "alice",
			SuppressPersistNotice: true,
		})
		if err != nil {
			t.Fatalf("PasswordWithTerminal() err = %v", err)
		}
		if principal != "bob@EXAMPLE.TEST" || string(pw) != "pw2" {
			t.Fatalf("got (%q, %q), want (bob@EXAMPLE.TEST, pw2)", principal, string(pw))
		}
	})

	t.Run("switch username rejects mismatched realm and invalid syntax", func(t *testing.T) {
		t.Parallel()
		for _, entered := range []string{
			"bob@other.test\n",
			"bob@a@example.test\n",
			"@example.test\n",
			"bob@\n",
			"DOMAIN\\bob@example.test\n",
			"   \n",
		} {
			term := &fakeTerminal{
				input:     bytes.NewBufferString(entered),
				passwords: [][]byte{nil},
			}
			_, _, err := prompt.PasswordWithTerminal(t.Context(), term, prompt.PasswordRequest{
				Realm:                 "EXAMPLE.TEST",
				DefaultUsername:       "alice",
				SuppressPersistNotice: true,
			})
			if !errors.Is(err, prompt.ErrInvalidUsername) {
				t.Errorf("entered %q: err = %v, want ErrInvalidUsername", entered, err)
			}
		}
	})
}

func TestPasswordWithTerminalCallbackShortWriteCancelAndZeroing(t *testing.T) {
	t.Parallel()

	t.Run("OnPasswordPrompt runs immediately before ReadPassword", func(t *testing.T) {
		t.Parallel()
		var events []string
		term := &fakeTerminal{
			passwords: [][]byte{[]byte("secret")},
			onReadPass: func() {
				events = append(events, "read")
			},
		}
		_, _, err := prompt.PasswordWithTerminal(t.Context(), term, prompt.PasswordRequest{
			ExpectedPrincipal: "alice@EXAMPLE.TEST",
			PersistTGT:        true,
			OnPasswordPrompt: func() {
				events = append(events, "callback")
			},
		})
		if err != nil {
			t.Fatalf("PasswordWithTerminal() err = %v", err)
		}
		if len(events) != 2 || events[0] != "callback" || events[1] != "read" {
			t.Fatalf("events = %v, want [callback read]", events)
		}
	})

	t.Run("short write fails closed before callback or ReadPassword", func(t *testing.T) {
		t.Parallel()
		callbackCalled := false
		term := &fakeTerminal{
			shortWrite: true,
			passwords:  [][]byte{[]byte("secret")},
		}
		_, pw, err := prompt.PasswordWithTerminal(t.Context(), term, prompt.PasswordRequest{
			ExpectedPrincipal: "alice@EXAMPLE.TEST",
			PersistTGT:        true,
			OnPasswordPrompt: func() {
				callbackCalled = true
			},
		})
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("err = %v, want io.ErrShortWrite", err)
		}
		if pw != nil || callbackCalled || term.passwordCalls != 0 {
			t.Fatalf("short write did not stop before reading credentials: pw=%v callback=%v calls=%d", pw, callbackCalled, term.passwordCalls)
		}
	})

	t.Run("write error on label fails closed before callback or ReadPassword", func(t *testing.T) {
		t.Parallel()
		writeErr := errors.New("broken tty")
		callbackCalled := false
		term := &fakeTerminal{
			writeErr:   writeErr,
			failAfterN: 1, // notice succeeds, prompt label fails
			passwords:  [][]byte{[]byte("secret")},
		}
		_, pw, err := prompt.PasswordWithTerminal(t.Context(), term, prompt.PasswordRequest{
			ExpectedPrincipal: "alice@EXAMPLE.TEST",
			Notice:            "Banner",
			PersistTGT:        true,
			OnPasswordPrompt: func() {
				callbackCalled = true
			},
		})
		if !errors.Is(err, writeErr) {
			t.Fatalf("err = %v, want %v", err, writeErr)
		}
		if pw != nil || callbackCalled || term.passwordCalls != 0 {
			t.Fatalf("write error did not stop before reading credentials: pw=%v callback=%v calls=%d", pw, callbackCalled, term.passwordCalls)
		}
	})

	t.Run("partial password bytes are zeroed on ReadPassword error", func(t *testing.T) {
		t.Parallel()
		partial := []byte("partial-secret")
		term := &fakeTerminal{
			passwords:    [][]byte{partial},
			passwordErrs: []error{context.Canceled},
		}
		_, pw, err := prompt.PasswordWithTerminal(t.Context(), term, prompt.PasswordRequest{
			ExpectedPrincipal: "alice@EXAMPLE.TEST",
			PersistTGT:        true,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if pw != nil {
			t.Fatalf("returned non-nil password on error: %q", string(pw))
		}
		if !bytes.Equal(partial, make([]byte, len(partial))) {
			t.Fatalf("partial password buffer was not zeroed: %q", string(partial))
		}
	})

	t.Run("context cancellation during ReadPassword", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		term := &fakeTerminal{
			onReadPass: cancel,
		}
		_, pw, err := prompt.PasswordWithTerminal(ctx, term, prompt.PasswordRequest{
			ExpectedPrincipal: "alice@EXAMPLE.TEST",
			PersistTGT:        true,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if pw != nil {
			t.Fatalf("returned non-nil password on cancel: %q", string(pw))
		}
	})
}
