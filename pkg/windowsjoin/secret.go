package windowsjoin

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

// ReadAuthorityPassword refuses redirected input; callers own and must clear
// the returned buffer. No plaintext-line, environment or argument fallback.
func ReadAuthorityPassword(input *os.File, prompt io.Writer) ([]byte, error) {
	if input == nil || prompt == nil {
		return nil, errors.New("secure interactive authority input and prompt destination required")
	}
	return readConsolePassword(int(input.Fd()), prompt, term.IsTerminal, term.ReadPassword)
}

const maxAuthorityPasswordBytes = 4096

func readConsolePassword(fd int, prompt io.Writer, terminal func(int) bool, read func(int) ([]byte, error)) ([]byte, error) {
	if !terminal(fd) {
		return nil, errors.New("authority password requires an interactive terminal; redirected input is not accepted")
	}
	if _, err := fmt.Fprintln(prompt, "Delegated AD authority password (secure console input; not logged):"); err != nil {
		return nil, errors.New("secure authority prompt could not be written")
	}
	password, readErr := read(fd)
	_, writeErr := fmt.Fprintln(prompt)
	if readErr != nil || writeErr != nil {
		clear(password)
		return nil, errors.New("secure authority input failed")
	}
	if len(password) == 0 || len(password) > maxAuthorityPasswordBytes {
		clear(password)
		return nil, errors.New("authority password must be nonempty and at most 4096 bytes")
	}
	return password, nil
}
