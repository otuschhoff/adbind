package windowsjoin

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJoinPromptLineIsBoundedAndDoesNotReadAhead(t *testing.T) {
	reader := strings.NewReader("ad.example.com\r\ndelegate\nfollowing-input")
	for _, want := range []string{"ad.example.com", "delegate"} {
		value, err := readJoinLine(reader)
		if err != nil || value != want {
			t.Fatal("line prompt buffered past boundary", value, err)
		}
	}
	rest, err := io.ReadAll(reader)
	if err != nil || string(rest) != "following-input" {
		t.Fatal("following input was consumed", err)
	}
	for _, value := range []string{"\n", " \r\n", "no-newline", strings.Repeat("x", 257) + "\n"} {
		if _, err := readJoinLine(strings.NewReader(value)); err == nil {
			t.Fatal("invalid prompt input accepted")
		}
	}
	for _, newline := range []string{"\n", "\r\n"} {
		if value, err := readJoinLine(strings.NewReader(strings.Repeat("x", 256) + newline)); err != nil || len(value) != 256 {
			t.Fatal("exact prompt bound rejected", err)
		}
	}

	if value, err := ReadJoinValue(nil, &bytes.Buffer{}, "Username: "); err == nil || value != "" {
		t.Fatal("missing interactive input accepted")
	}
}

type joinPromptReader struct {
	err error
}

func (r joinPromptReader) Read([]byte) (int, error) { return 0, r.err }

func TestJoinPromptFailuresAndRedirectedInput(t *testing.T) {
	for _, err := range []error{nil, errors.New("input unavailable")} {
		if _, actual := readJoinLine(joinPromptReader{err: err}); actual == nil {
			t.Fatal("reader failure hidden")
		}
	}
	input, err := os.Create(filepath.Join(t.TempDir(), "redirected-input"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := input.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if _, writeInputErr := input.WriteString("delegate\nmust-not-consume"); writeInputErr != nil {
		t.Fatal(writeInputErr)
	}
	if _, seekInputErr := input.Seek(0, io.SeekStart); seekInputErr != nil {
		t.Fatal(seekInputErr)
	}
	var output bytes.Buffer
	if _, readJoinErr := ReadJoinValue(input, &output, "Username: "); readJoinErr == nil || output.Len() != 0 {
		t.Fatal("redirected input accepted or prompted")
	}
	position, err := input.Seek(0, io.SeekCurrent)
	if err != nil || position != 0 {
		t.Fatal("redirected input consumed", position, err)
	}
}
