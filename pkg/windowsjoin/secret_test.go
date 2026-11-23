package windowsjoin

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

type failingPrompt struct{ writes int }

func (w *failingPrompt) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == 2 {
		return 0, errors.New("DO-NOT-LOG")
	}
	return len(p), nil
}

func TestSecureAuthorityInput(t *testing.T) {
	for _, kind := range []string{"valid", "maximum", "redirected", "empty", "oversized", "read failure", "prompt failure", "newline failure"} {
		t.Run(kind, func(t *testing.T) {
			secret := []byte(" leading and trailing whitespace ")
			switch kind {
			case "empty":
				secret = nil
			case "maximum":
				secret = bytes.Repeat([]byte("s"), 4096)
			case "oversized":
				secret = bytes.Repeat([]byte("s"), 4097)
			}
			var output bytes.Buffer
			var writer io.Writer = &output
			switch kind {
			case "prompt failure":
				writer = errorWriter{}
			case "newline failure":
				writer = &failingPrompt{}
			}
			read := false
			result, err := readConsolePassword(123, writer, func(fd int) bool {
				if fd != 123 {
					t.Fatal("incorrect console handle")
				}
				return kind != "redirected"
			}, func(int) ([]byte, error) {
				read = true
				if kind == "read failure" {
					return secret, errors.New("DO-NOT-LOG")
				}
				return secret, nil
			})
			switch kind {
			case "valid", "maximum":
				if err != nil || !bytes.Equal(result, secret) || kind == "maximum" && len(result) != 4096 ||
					kind == "valid" && string(result) != " leading and trailing whitespace " {
					t.Fatal("input modified the authority password", err)
				}
				clear(result)
			case "redirected", "prompt failure":
				if err == nil || result != nil || strings.Contains(err.Error(), "DO-NOT-LOG") {
					t.Fatal("invalid input succeeded or leaked diagnostics", err)
				}
				if read {
					t.Fatal("input consumed before terminal/prompt validation")
				}
			default:
				if err == nil || result != nil || strings.Contains(err.Error(), "DO-NOT-LOG") {
					t.Fatal("invalid input succeeded or leaked diagnostics", err)
				}
				if len(bytes.Trim(secret, "\x00")) != 0 {
					t.Fatal("failed secret input retained plaintext")
				}
			}
			if strings.Contains(output.String(), "leading") || strings.Contains(output.String(), "DO-NOT-LOG") {
				t.Fatal("prompt exposed password or raw diagnostics")
			}
		})
	}
	if _, err := ReadAuthorityPassword(nil, io.Discard); err == nil {
		t.Fatal("missing console accepted")
	}
}

type errorWriter struct{}

func (errorWriter) Write([]byte) (int, error) { return 0, errors.New("DO-NOT-LOG") }

func TestRedirectedAuthorityInputIsNotConsumed(t *testing.T) {
	input, output, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := input.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if _, writeOutputErr := output.Write([]byte("DO-NOT-CONSUME")); writeOutputErr != nil {
		if closeErr := output.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal(writeOutputErr)
	}
	if closeOutputErr := output.Close(); closeOutputErr != nil {
		t.Fatal(closeOutputErr)
	}
	var prompt bytes.Buffer
	if password, readPasswordErr := ReadAuthorityPassword(input, &prompt); readPasswordErr == nil || password != nil || prompt.Len() != 0 {
		t.Fatal("redirected input accepted or prompted", readPasswordErr)
	}
	remaining, err := io.ReadAll(input)
	if err != nil || string(remaining) != "DO-NOT-CONSUME" {
		t.Fatal("redirected input was consumed", err)
	}
}
