//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func isJoinTerminal(input io.Reader) bool {
	file, ok := input.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

func readJoinInputLine(ctx context.Context, input io.Reader) (string, error) {
	file, ok := input.(*os.File)
	if !ok || !isJoinTerminal(file) {
		return "", errors.New("join input requires an interactive terminal")
	}
	var data []byte
	defer func() { clear(data) }()
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		poll := []unix.PollFd{{Fd: int32(file.Fd()), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, 50)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("poll join terminal: %w", err)
		}
		if n == 0 {
			continue
		}
		var unit [1]byte
		n, err = file.Read(unit[:])
		if err != nil {
			return "", err
		}
		if n != 1 {
			return "", io.EOF
		}
		switch unit[0] {
		case '\n', '\r':
			return string(data), nil
		case 3:
			return "", context.Canceled
		case 4:
			return "", io.EOF
		case 8, 127:
			if len(data) > 0 {
				data[len(data)-1] = 0
				data = data[:len(data)-1]
			}
		default:
			if len(data) == 4096 {
				return "", errors.New("join input exceeds 4096 bytes")
			}
			data = append(data, unit[0])
		}
	}
}

func readJoinPassword(ctx context.Context, input io.Reader) (_ string, err error) {
	file, ok := input.(*os.File)
	if !ok || !isJoinTerminal(file) {
		return "", errors.New("password input requires an interactive terminal")
	}
	state, err := term.MakeRaw(int(file.Fd()))
	if err != nil {
		return "", fmt.Errorf("disable password echo: %w", err)
	}
	defer func() { err = errors.Join(err, term.Restore(int(file.Fd()), state)) }()
	return readJoinInputLine(ctx, file)
}

func promptLine(label string) (string, error) {
	if !isJoinTerminal(os.Stdin) {
		return "", errors.New("username input requires an interactive terminal; supply --user explicitly")
	}
	if _, err := fmt.Fprint(os.Stdout, label); err != nil {
		return "", fmt.Errorf("write join input prompt: %w", err)
	}
	value, err := readJoinInputLine(context.Background(), os.Stdin)
	if err != nil {
		return "", err
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("input cannot be empty")
	}
	return value, nil
}

func promptPassword(label string) (string, error) {
	if !isJoinTerminal(os.Stdin) {
		return "", errors.New("password input requires an interactive terminal")
	}
	if _, err := fmt.Fprint(os.Stdout, label); err != nil {
		return "", fmt.Errorf("write join password prompt: %w", err)
	}
	value, err := readJoinPassword(context.Background(), os.Stdin)
	_, newlineErr := fmt.Fprintln(os.Stdout)
	if err != nil || newlineErr != nil {
		return "", errors.Join(err, newlineErr)
	}
	if value == "" {
		return "", errors.New("password cannot be empty")
	}
	return value, nil
}
