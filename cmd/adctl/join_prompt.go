//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func isJoinTerminal(input io.Reader) bool {
	_, _, ok := joinTerminal(input)
	return ok
}

func joinTerminal(input io.Reader) (*os.File, int32, bool) {
	file, ok := input.(*os.File)
	if !ok || file == nil {
		return nil, 0, false
	}
	fd := file.Fd()
	if fd > math.MaxInt32 || !term.IsTerminal(int(fd)) {
		return nil, 0, false
	}
	return file, int32(fd), true
}

func readJoinInputLine(ctx context.Context, input io.Reader) (string, error) {
	file, fd, ok := joinTerminal(input)
	if !ok {
		return "", errors.New("join input requires an interactive terminal")
	}
	var data []byte
	defer func() { clear(data) }()
	for {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("read join terminal input: %w", err)
		}
		poll := []unix.PollFd{{Fd: fd, Events: unix.POLLIN}}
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
			return "", fmt.Errorf("read join terminal byte: %w", err)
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
	file, fd, ok := joinTerminal(input)
	if !ok {
		return "", errors.New("password input requires an interactive terminal")
	}
	state, err := term.MakeRaw(int(fd))
	if err != nil {
		return "", fmt.Errorf("disable password echo: %w", err)
	}
	defer func() {
		if restoreErr := term.Restore(int(fd), state); restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("restore join terminal: %w", restoreErr))
		}
	}()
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
