package prompt_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/kerberos/prompt"
)

type fakeConfirmTerminal struct {
	in  *bytes.Buffer
	out *bytes.Buffer
}

func (f *fakeConfirmTerminal) Read(p []byte) (int, error)  { return f.in.Read(p) }
func (f *fakeConfirmTerminal) Write(p []byte) (int, error) { return f.out.Write(p) }
func (f *fakeConfirmTerminal) ReadPassword(context.Context) ([]byte, error) {
	return nil, io.EOF
}
func (f *fakeConfirmTerminal) Close() error { return nil }

func TestConfirmWithTerminal(t *testing.T) {
	t.Parallel()

	t.Run("accepts yes", func(t *testing.T) {
		t.Parallel()
		term := &fakeConfirmTerminal{in: bytes.NewBufferString("YES\n"), out: &bytes.Buffer{}}
		ok, err := prompt.ConfirmWithTerminal(t.Context(), term, prompt.ConfirmRequest{Plan: "PLAN\n"})
		if err != nil || !ok {
			t.Fatalf("ConfirmWithTerminal = (%v, %v), want (true, nil)", ok, err)
		}
		if !strings.Contains(term.out.String(), "PLAN\n") {
			t.Fatalf("plan not written: %q", term.out.String())
		}
	})

	t.Run("re-prompts on y then accepts yes", func(t *testing.T) {
		t.Parallel()
		term := &fakeConfirmTerminal{in: bytes.NewBufferString("y\nyes\n"), out: &bytes.Buffer{}}
		ok, err := prompt.ConfirmWithTerminal(t.Context(), term, prompt.ConfirmRequest{})
		if err != nil || !ok {
			t.Fatalf("ConfirmWithTerminal = (%v, %v), want (true, nil)", ok, err)
		}
		if !strings.Contains(term.out.String(), "full word 'yes'") {
			t.Fatalf("expected retry prompt, got %q", term.out.String())
		}
	})

	t.Run("rejects no", func(t *testing.T) {
		t.Parallel()
		term := &fakeConfirmTerminal{in: bytes.NewBufferString("no\n"), out: &bytes.Buffer{}}
		ok, err := prompt.ConfirmWithTerminal(t.Context(), term, prompt.ConfirmRequest{})
		if err != nil || ok {
			t.Fatalf("ConfirmWithTerminal = (%v, %v), want (false, nil)", ok, err)
		}
	})
}
