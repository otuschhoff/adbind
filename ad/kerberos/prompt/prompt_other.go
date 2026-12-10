//go:build !linux

package prompt

import "context"

func readTerminalPassword(context.Context, PasswordRequest) (string, []byte, error) {
	return "", nil, ErrNoTerminal
}
