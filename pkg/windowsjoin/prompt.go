package windowsjoin

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// ReadJoinValue is for domain/username input only, never password input.
func ReadJoinValue(input *os.File, out io.Writer, label string) (string, error) {
	if input == nil || out == nil || !term.IsTerminal(int(input.Fd())) {
		return "", errors.New("domain/username prompt requires an interactive terminal; supply --domain and --user explicitly")
	}
	if _, err := fmt.Fprint(out, label); err != nil {
		return "", errors.New("domain/username prompt could not be written")
	}
	return readJoinLine(input)
}

func readJoinLine(input io.Reader) (string, error) {
	var buf [maxAuthorityLen + 1]byte
	data := buf[:0]
	var unit [1]byte
	// Do not buffer ahead into the following prompt or secure password input.
	for {
		n, err := input.Read(unit[:])
		if n == 1 && unit[0] == '\n' {
			return finishJoinLine(data)
		}
		if n == 1 && (len(data) > maxAuthorityLen || len(data) == maxAuthorityLen && unit[0] != '\r') {
			return "", errors.New("domain/username input exceeds 256 bytes")
		}
		if err != nil {
			return "", errors.New("domain/username input failed; supply explicit flags")
		}
		if n == 0 {
			return "", errors.New("domain/username input made no progress")
		}
		if n == 1 {
			data = append(data, unit[0])
		}
	}
}

func finishJoinLine(data []byte) (string, error) {
	value := strings.TrimSpace(string(data))
	if value == "" {
		return "", errors.New("domain/username input cannot be empty")
	}
	return value, nil
}
